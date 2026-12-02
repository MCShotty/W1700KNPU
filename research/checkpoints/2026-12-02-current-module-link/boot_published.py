"""Boot the checked RV32 bytes from the refreshed provider's published DATA and enroll cold DMA."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import struct

from refresh_inputs import HERE, LOCAL_CHECKS, LOCK, PREPARED, PROVIDER_POST, ROOT, current_evidence, digest, link, path_under, require, save
from npu_replay_proof import read_pinned
from verify_npu_coherent_window import fixed_reservations, placement_conflicts, verify_dtb
from verify_coherent_budget import order_pages, first_fit
from test_cold_probe_lifetime import function
from test_provider_plan_native import ProviderRequest
import cold_client_native
import native_cold_observer
import test_rro_wire_native_pair as matrix
from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE

RAW = matrix.raw
FIXED = ('binary', 'tx-bufid', 'pkt', 'tx-pkt', 'ba')


def layout(window, pool_bytes, align, fixed, plan, tx_bytes, ring_bytes):
    require(len(plan) == 12 and list(plan[:10]) == [v for n in FIXED for v in fixed[n]] and plan[11] == 256,
            'Published plan does not match all five board reservations or mailbox size')
    base = plan[10]
    require(pool_bytes == align == 16 << 20 and base % align == 0 and window[0] <= base <= window[1] - pool_bytes and
            all(base + pool_bytes <= lo or lo + size <= base for lo,size in fixed.values()),
            'The modeled pool cannot start at the published request address')
    require(len(tx_bytes) == 6 and all(v > 0 for v in tx_bytes) and ring_bytes > 0, 'Invalid cold geometry')
    bitmap, requests = 0, []
    for role, size in [*(('mailbox',256) for _ in range(8)), ('rx_event',ring_bytes),
                       *(('tx',n) for n in tx_bytes)]:
        pages = order_pages(size,4096)
        page, bitmap = first_fit(bitmap,pool_bytes//4096,pages)
        requests.append(dict(role=role, dma=base + page * 4096, bytes=size, reserved=pages * 4096))
    return requests


class Mailbox:
    """Drive the existing raw mailbox caller without changing the reviewed CPU hooks."""
    message = ProviderRequest.message

    def __init__(self, engine, spans):
        self.engine = engine
        self.request_address = spans[0]['dma']
        self.request_alias = (self.request_address & 0x3fffffff) | 0x40000000
        self.request_reads, self.wire_frames, self.pages = [], [], {}
        self.engine.rpc_extent_pages = set()
        self.accesses = dict(read=0, write=0)
        self.extent_writes = 0
        for s in spans:
            self.map_span(s)
        self.hooks = [engine.cpu.hook_add(mask,self._watch, label, self.request_alias,
                       self.request_alias+(16<<20)-1) for mask,label in
                      ((UC_HOOK_MEM_READ,'read'),(UC_HOOK_MEM_WRITE,'write'))]

    def __getattr__(self, key):
        return getattr(self.engine, key)

    def map_span(self, span):
        alias = (span['dma'] & 0x3fffffff) | 0x40000000
        size, reserved = span['bytes'], span['reserved']
        require(alias % 4096 == reserved % 4096 == 0 and 0 < size <= reserved and
                self.request_alias <= alias <= self.request_alias+(16<<20)-reserved, 'Invalid pool mapping')
        pages = range(alias >> 12, (alias + reserved) >> 12)
        require(all(page not in self.pages for page in pages), 'Overlapping pool page')
        self.engine.cpu.mem_map(alias,span['reserved'])
        self.engine.retained.append((alias,span['bytes']))
        for page in pages:
            self.pages[page] = (alias, alias+size, span['role'])
        if type(span['role']) is int:
            self.engine.rpc_extent_pages.update(pages)

    def _watch(self, cpu, access, addr, size, value, label):
        lo, hi, role = self.pages.get(addr >> 12, (0,0,None))
        require(role is not None and lo <= addr < addr+size <= hi, 'Access beyond modeled DMA payload')
        self.accesses[label] += 1
        if type(role) is int and label == 'write':
            self.extent_writes += 1
        if label == 'read' and not self.engine.rpc_active and self.request_alias <= addr < self.request_alias+256:
            self.request_reads.append(dict(offset=addr-self.request_alias,size=size))


def run(args):
    require(os.environ.get('NPU_EMULATION_TIMEOUT_US') == '10000000', 'Use original boot wall limit')
    evidence = current_evidence()
    require(digest(LOCK) == evidence['source_lock_sha256'], 'Wrong active source lock')
    producer_pin = None
    if args.producer or args.producer_pin or args.lifecycle == 'full':
        require(args.producer and args.producer_pin, 'Full replay needs an independently pinned current producer')
        pdir = path_under(ROOT/'.local/npu-current-package-stage',args.producer,directory=True)
        producer, producer_pin = read_pinned(path_under(pdir,'producer.json'),args.producer_pin)
        require(producer['format'] == 'w1700k-december-module-producer-v1' and
                producer['source_lock_sha256'] == digest(LOCK) and
                producer['checked_pair'] == evidence['firmware_install']['installed'] and
                producer['package_readback']['autoload_verified'] is True, 'Wrong kernel/radio producer')
    require(not args.lifecycle or args.enroll, 'Lifecycle requires the real enrollment prefix')
    model = path_under(ROOT,Path(LOCAL_CHECKS) / 'board.dtb')
    dt = verify_dtb(model)
    require(dt['dtb_sha256'] == evidence['board_dtb_from_source']['dtb_sha256'], 'Wrong board DTB')
    base = path_under(link.SCRATCH,Path(PREPARED) / 'linux-6.18.64',directory=True)
    provider = path_under(base,'drivers/net/ethernet/airoha/airoha_npu.c')
    require(digest(provider) == PROVIDER_POST, 'Wrong provider')
    publication_dir = path_under(ROOT/'.local/npu-loader-publish-20261010',args.publication,directory=True)
    pub, _ = read_pinned(path_under(publication_dir,'result.json'),args.publication_pin)
    require(pub['passed'] is True and pub['inputs'][provider.relative_to(ROOT).as_posix()] == PROVIDER_POST and
            all(digest(path_under(ROOT,p)) == sha for p,sha in pub['inputs'].items()), 'Unverified loader inputs')
    published = [path_under(publication_dir/'nominal',n) for n in ('CODE-copied.bin','DATA-published.bin')]
    require(all(digest(p) == pub['publication_output'][p.name] for p in published), 'Wrong publication outputs')
    code, data = (p.read_bytes() for p in published)
    plan = struct.unpack_from('<12I',data,0x6300)
    identity = data[0x63a0:0x63a8]
    source = provider.read_text()
    tx, = re.findall(r'static const u32 expected\[\]\s*=\s*\{([^}]+)\};',
                     function(source,'airoha_npu_wlan_alloc_tx_buffers_session'))
    sizes = [int(n.strip(),0) for n in tx.split(',')]
    rx = path_under(base,'drivers/net/ethernet/airoha/w1700k/cold-rx-event.h').read_text()
    def constant(n):
        match, = re.findall(r'^#define NPU_COLD_RX_EVENT_'+n+r'\s+([0-9]+)u$',rx,re.M)
        return int(match)
    spans = layout(dt['pool_window'],dt['pool_size'],dt['pool_alignment'],dt['fixed_npu_regions'],plan,
                   sizes,constant('COUNT')*constant('STRIDE'))
    occupied = fixed_reservations(model)
    require(not placement_conflicts(plan[10],dt['pool_size'],occupied),
            'Modeled pool overlaps a fixed board reservation')
    legacy_overlap = placement_conflicts(0x88000000,dt['pool_size'],occupied)
    require('/reserved-memory/qdma0-buf@87000000' in legacy_overlap, 'Unexpected legacy DMA geometry')
    pair = path_under(link.SCRATCH,'openwrt-upgrade-20261202/checked-pair',directory=True)
    checked, _ = read_pinned(path_under(pair,'manifest.json'),evidence['firmware_install']['manifest_sha256'])
    adapter = path_under(ROOT / '.local', ROOT / args.adapter)
    native, _ = read_pinned(adapter,args.adapter_pin)
    require(all(digest(path_under(ROOT,p)) == v for p,v in (native['inputs']|native['headers']).items()),
            'Native observer input drift')
    observer = native_cold_observer.load_reviewed(adapter)
    kind = native_cold_observer.make_pair_type(matrix.Pair,observer)
    h, paths, symbols, _ = RAW.load(pair,factory=kind,published=(code,data))
    require(any(identity), 'Missing publication identity')
    port = Mailbox(h, spans)
    if args.enroll:
        h.configure_observers(symbols,checked,code,port.request_alias)
        h.install_block_hook()
        h.bss_zero()
        require(not any(start <= matrix.DMA < end+1 for start,end,_ in h.cpu.mem_regions()),
                'Legacy RRO backing unexpectedly mapped in the current-board replay')
    h.hart = 0
    h.cpu.context_restore(h.fresh)
    require(h.reset() == 0x8400420a, 'Raw reset did not reach bootstrap')
    require(bytes(h.cpu.mem_read(matrix.BOOT + 32,48)) == data[0x6300:0x6330], 'Firmware did not adopt published plan')
    stale = port.message([0x30,10,0], address=RAW.composition.native.REQUEST)
    require(stale['flags'] == 3 and not stale['reads'] and not stale['callbacks'], 'Stale request was accepted')
    host = RAW.composition.control.Host(paths)
    require(RAW.composition.control.exchange(host,port)[0] == RAW.composition.control.ACCEPTED,'DISCOVER failed')
    version = port.message([0x30,10,0])
    require(version['flags'] == 7 and version['words'][2] == 0x457, 'Firmware version exchange failed')
    setup = RAW.composition.boot.setup(port,run_clear=True)
    RAW.composition.control.advance(host,port)
    h.finish_coordinator()
    workers = [h.worker(i) for i in range(1,8)]
    h.on_core0()
    require(RAW.composition.control.exchange(host,port)[0] == RAW.composition.control.ACCEPTED and
            host.state[0] == RAW.composition.control.PARKED and host.state[10] == 255 and
            [h.get32(matrix.STATE+20+4*i) for i in range(8)] == [1]*8, 'Not all harts parked')
    before = [port.message(frame)['flags'] for frame in ([0x10,1,1536],[0x12,1,1024],[0x1a,1,512])]
    require(before == [3]*3, 'Strict operations unexpectedly admitted')
    commands = [(0x1f,0x100,0x20000000),(0x1f,0x101,0x100000)] + [
        (0x1f,0x102+i,s['dma']) for i,s in enumerate(spans[:8])] + [(0x1f,0x110,spans[8]['dma'])] + [
        (0x1f,0x10a+i,s['dma']) for i,s in enumerate(spans[9:])]
    for cmd in commands:
        cold_client_native.exchange(host,port,cmd)
    h.check_hooks()
    require(bytes(h.cpu.mem_read(matrix.BOOT+32,48)) == data[0x6300:0x6330] and
            port.accesses['read'] and port.accesses['write'], 'Missing mailbox access or changed plan')
    for n,pin in checked['inputs'].items():
        require(digest(path_under(ROOT,n)) == pin,'Firmware input changed: '+n)
    dest = link.output_name(ROOT/'.local/npu-current-package-stage',args.name)
    dest.mkdir()
    # OPEN contains the actual cold session identity and all modeled extents, but publishes no DMA table.
    server = matrix.words(bytes(h.cpu.mem_read(RAW.composition.boot.SESSION,20)))
    identity_words = [0x11223344,0xdeadbeef,0x55667788,0x9abcdef0,*server[:4],1,args.profile]
    cold_plan = matrix.packed(identity_words + [v for i in (*range(8),*range(9,15),8)
                             for v in (spans[i]['dma'],spans[i]['bytes'])] + list(plan) + [0x20000000,0x100000])
    require(len(cold_plan) == 216, 'Bad RRO plan')
    binary, _ = matrix.build_oracle(dest)
    oracle = matrix.Oracle(binary,cold_plan,dest)
    okay = False
    try:
        opseq = matrix.next_sequence(h)
        request, expected = oracle.request(matrix.OPEN,opseq)
        response = port.message(matrix.words(request))
        require(response['flags'] == 7, 'RRO OPEN was not acknowledged')
        matrix.reply(request, matrix.packed(response['words']))
        h.broker = RAW.image.symbols(symbols['rro-wire'])['npu_emulation_rro_session_state']
        broker_sha = matrix.compare_broker(h,oracle,cold_plan,opseq,dest,'published-open')
        okay = True
    finally:
        oracle.close(okay)
    enrollment = None
    lifecycle = None
    if args.enroll:
        import pool_enrollment
        enrollment = pool_enrollment.enroll(h,port,cold_plan,oracle.layout,spans,dt['pool_size'],dest)
        enrollment['checker_sha256'] = digest(Path(pool_enrollment.__file__))
        if args.lifecycle:
            import pool_lifecycle
            lifecycle = pool_lifecycle.run(h,port,cold_plan,spans,enrollment,oracle.layout,opseq,dest,args.lifecycle)
    save(dest/'result.json', dict(source_lock_sha256=digest(LOCK),provider_sha256=digest(provider),
         publication_sha256=args.publication_pin, code_sha256=digest(published[0]), published_data_sha256=digest(published[1]),
         manifest_sha256=evidence['firmware_install']['manifest_sha256'], board_dtb_sha256=dt['dtb_sha256'],
         adapter_sha256=args.adapter_pin, native_observer_API=observer.COLD_OBSERVER_API_VERSION,
         published_plan=list(plan), pool_bytes=dt['pool_size'], modeled_pool_base=plan[10], modeled_allocations=spans,
         fixed_board_reservations=len(occupied), legacy_pool_conflicts=legacy_overlap,
         synthetic_postload_plan_writes=False, raw_reset=True, bootstrap_steps=len(setup), harts_parked=1+len(workers),
         stale_mailbox_refused=True, strict_denials=before, firmware_version=version['words'][2],
         cold_frames=commands, guest_pool_accesses=port.accesses, original_boot_wall_us=10000000,
         profile=args.profile, rro_enrollment=enrollment, lifecycle=lifecycle, producer_sha256=producer_pin,
         rro_open=dict(sequence=opseq, journal_bytes=len(expected), journal_sha256=hashlib.sha256(expected).hexdigest(),
                       broker_sha256=broker_sha), runner_sha256=digest(Path(__file__)),
         full_rro_replay=False, physical_dma_placement=False, image=False, hardware=False))
    print('Actual published reset, eight parked harts and',len(commands),'cold frames:',digest(dest/'result.json'))


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('publication','publication-pin','adapter','adapter-pin','name'):
        p.add_argument('--'+key,required=True)
    p.add_argument('--profile',type=int,choices=(0,1,2),default=0)
    p.add_argument('--enroll',action='store_true')
    p.add_argument('--lifecycle',choices=('first','pilot','full'))
    p.add_argument('--producer')
    p.add_argument('--producer-pin')
    run(p.parse_args())
