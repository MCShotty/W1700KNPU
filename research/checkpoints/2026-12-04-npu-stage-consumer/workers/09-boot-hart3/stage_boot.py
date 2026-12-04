#!/usr/bin/env python3
"""Replay the checked stage publication and cold reset, offline.

Use --root CHECKOUT and optionally --stage-dir DIR (containing stage_build.py).
Keep the launcher, checkout, build module and interpreter outside /tmp. --write
creates a new private STAGE_BOOT.json (or --receipt FILE); --compare is default.
"""
import argparse
from contextlib import contextmanager
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

CK = Path('research/checkpoints')
STAGE = CK / '2026-12-04-npu-stage-consumer'
READER = CK / '2026-12-04-rx-reader'
INGRESS = CK / '2026-12-04-rx-staging-ingress'
DELIVERY = CK / '2026-12-04-rx-delivery'
RESET = READER / 'workers/09-reader-reset'
READER_ID = 'a58b87520cb7b95969e407fdc69526a59840648f705b3f19bbf12b6a24f0d975'
SITE, ENTRY, RESUME = 0x8400e51e, 0x84054b00, 0x8400e636
WORKER, STARTUP, OUTER = 0x8400e3fc, 0x8400e440, 0x8400e4d4
ABSOLUTE = dict(rxs_worker_tail=RESUME, rxs_publish=0x8400f8be, rxs_free=0x84004d0e)
STRICT = ((0x10, 1, 1536), (0x12, 1, 1024), (0x1a, 1, 512))
MEMORY_MAX = 384 << 20


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(buf):
    return sha256(buf).hexdigest()


def at(code, base, pc, size):
    i = pc - base
    need(0 <= i < i + size <= len(code), f'CODE extent at {pc:#x}')
    return code[i:i+size]


def jump_to(raw, pc, target):
    w = int.from_bytes(raw, 'little')
    d = ((w >> 31) << 20) | ((w >> 21 & 0x3ff) << 1) | ((w >> 20 & 1) << 11) | (w & 0xff000)
    return len(raw) == 4 and w & 0xfff == 0x6f and pc + d - ((w >> 31) << 21) == target


def stage_delta(reader, code, base, body):
    s, e = SITE - base, ENTRY - base
    jump = at(code, base, SITE, 4)
    need(jump_to(jump, SITE, ENTRY) and 0 <= s < s+4 <= e < e+len(body) <= len(reader) and
         code == reader[:s] + jump + reader[s+4:e] + body + reader[e+len(body):],
         'Stage CODE is not the reader with just the detour and linked section')
    return jump


def read_link(path, info):
    from elftools.elf.elffile import ELFFile

    raw = path.read_bytes()
    elf = ELFFile(io.BytesIO(raw))
    need(elf.elfclass == 32 and elf.little_endian and elf['e_machine'] == 'EM_RISCV' and
         elf['e_type'] == 'ET_EXEC' and elf['e_entry'] == ENTRY, 'Wrong stage ELF header')
    table = elf.get_section_by_name('.symtab')
    need(table is not None, 'Missing stage ELF symbols')

    def symbol(name):
        hits = table.get_symbol_by_name(name)
        need(hits and len(hits) == 1, 'Missing or ambiguous stage symbol: ' + name)
        return hits[0]

    bridge = symbol('w1700k_stage_enter')
    index, size = bridge['st_shndx'], bridge['st_size']
    need(type(index) is int and bridge['st_value'] == ENTRY and bridge['st_info']['type'] == 'STT_FUNC',
         'Wrong stage bridge symbol')
    section = elf.get_section(index)
    body = section.data()
    need(section.name == '.rx_consumer' and section['sh_addr'] == ENTRY and section['sh_flags'] == 6 and
         section['sh_type'] == 'SHT_PROGBITS' and 4 <= size <= len(body) <= 0x1500 and
         info['body_bytes'] in (len(body), body) and info['body_sha256'] == digest(body), 'Wrong stage ELF body')
    tail = body[size-4:size]
    need(jump_to(tail, ENTRY+size-4, RESUME), 'Stage bridge does not jump to the native continuation')
    consume = symbol('rxs_consume')
    need(consume['st_shndx'] == index and consume['st_info']['type'] == 'STT_FUNC' and
         ENTRY+size <= consume['st_value'] < ENTRY+len(body), 'Wrong linked C consumer')
    symbols = dict(w1700k_stage_enter=ENTRY, rxs_consume=consume['st_value'], **ABSOLUTE)
    for name, addr in ABSOLUTE.items():
        s = symbol(name)
        need(s['st_shndx'] == 'SHN_ABS' and s['st_value'] == addr, 'Wrong native target: ' + name)
    need(all(info['symbols'].get(k, v) == v for k, v in symbols.items()), 'Stage ELF/build symbol mismatch')
    return body, dict(site=SITE, entry=ENTRY, resume=RESUME, elf_sha256=digest(raw), symbols=symbols,
                      body_bytes=len(body), body_sha256=digest(body), bridge_tail_pc=ENTRY+size-4,
                      bridge_tail=tail.hex())


def check_live_data(off, reader_raw, reader_live, raw, live):
    need(0 < off < len(raw) == len(live) <= 0x8000 and live != raw and live != reader_live and
         raw[:off] == reader_raw[:off] and live[:off] == reader_live[:off] and live[off:] == raw[off:],
         'Loader DATA is not the reader publication with the matched stage descriptor')


def publication(build, image, reference):
    with tempfile.TemporaryDirectory(dir='/tmp') as td:
        selected, reader, consumer, info = build.build(Path(td))
        body, link = read_link(Path(td) / 'stage.elf', info)
    with tempfile.TemporaryDirectory(dir='/tmp') as td:
        live, proof = build.published(Path(td))  # Checked C loader; never substitute the direct raw pair.
    need(proof and len(live) == 3, 'Missing stage publisher result')
    ids = {}
    for name, (rc, rd), (lc, ld) in zip(('selected', 'reader', 'consumer'), (selected, reader, consumer), live):
        need(rc == lc and 0 < len(lc) <= image.CODE_LIMIT and 0 < len(rd) == len(ld) <= 0x8000,
             'Wrong raw/publication pair: ' + name)
        ids[name] = dict(code=digest(lc), data_raw=digest(rd), data_published=digest(ld))
    need(ids['reader'] == {k: reference[k] for k in ids['reader']}, 'Not the qualified reader predecessor')
    code, data = live[2]
    raw_data = consumer[1]
    need((info['site'], info['entry'], info['resume'], info['code'], info['data']) ==
         (SITE, ENTRY, RESUME, ids['consumer']['code'], ids['consumer']['data_raw']), 'Wrong stage build identity')
    # Earlier publishers expose stable build fields here; the stage interface leaves other proof fields opaque.
    if isinstance(proof, dict) and isinstance(proof.get('build'), dict):
        fields = ('code', 'data', 'site', 'entry', 'resume', 'body_sha256')
        need(all(proof['build'].get(k, info[k]) == info[k] for k in fields), 'Publisher build differs from direct build')
    check_live_data(image.DESCRIPTOR_OFFSET, reader[1], live[1][1], raw_data, data)
    link['detour'] = stage_delta(reader[0], code, image.CODE, body).hex()
    return code, data, selected[0], ids, link


def gate_sites(manifest, selected, code, base, watch):
    gates = {}
    for role, pc in (('startup', STARTUP), ('outer', OUTER)):
        rows = [r for r in manifest['hooks'] if r['site'] == pc]
        need(len(rows) == 1, f'No unique selected hook at {pc:#x}')
        row = rows[0]
        target = row['target']
        hook, prefix = at(code, base, pc, 4), at(code, base, target, 12)
        need(jump_to(hook, pc, target) and hook.hex() == row['after'] and
             hook == at(selected, base, pc, 4) and prefix == at(selected, base, target, 12),
             f'Selected {role} detour changed')
        watch(pc, 4)
        watch(target, 12)
        gates[role] = dict(symbol=row['symbol'], site=pc, target=target, hook=hook.hex(), target_prefix=prefix.hex())
    return gates


@contextmanager
def hooks(cpu):
    handles = []

    def add(*args, **kw):
        handles.append(cpu.hook_add(*args, **kw))

    try:
        yield add
    finally:
        for handle in reversed(handles):
            cpu.hook_del(handle)


def not_taken(sites):
    return dict(outer_site=OUTER, outer_body=sites['outer']['target'], work_loop=0x8400e4cc,
                primary0=0x8400e4e0, primary1=0x8400e4ea, before_stage0=0x8400e500,
                before_stage1=0x8400e510, continuation=RESUME, native_free=0x8400e680,
                native_publish=0x8400e6fa, native_retry=0x8400e7da)


def overlaps(addr, width, cell):
    a, z = cell
    return addr < a+z and a < addr+width


def check_trace(t, worker):
    sites, poll, cells = t['sites'], t['stopped_pc'], t['cells']
    prefix = [['worker-entry', WORKER], ['startup-site', STARTUP], ['startup-body', sites['startup']['target']]]
    route = [r[:2] for r in t['pcs']]
    need(t['hart'] == worker['hart'] == 3 and worker['startup_site'] == hex(STARTUP) and
         worker['parked'] == 1 and worker['pc'] == hex(poll) and sites['startup']['site'] == STARTUP and
         sites['outer']['site'] == OUTER and route[:3] == prefix and len(route) >= 4 and
         all(r == ['barrier-poll', poll] for r in route[3:]) and [r[2] for r in t['pcs'][:2]] == [2, 4],
         'No direct hart3 startup-to-barrier trace')
    need(t['not_taken'] == {k: [pc, 0] for k, pc in not_taken(sites).items()}, 'Unexpected outer/work path')
    before, after = t['before'], t['after']
    protected = [k for k in cells if k != 'parked']
    need(before['parked'] == 0 and after['parked'] == 1 and before['state'] == 1 and before['admission'] == 0 and
         all(before[k] == after[k] for k in protected) and all(r[3] == before for r in t['pcs'][:4]),
         'Hart3 did not park in the closed gate')
    access = t['access']
    need(['read', poll, cells['state'][0], 4, 1] in access and
         any(op == 'write' and [a, z, v] == [cells['parked'][0], 4, 1] for op, _, a, z, v in access) and
         not any(op == 'write' and any(overlaps(a, z, cells[k]) for k in protected)
                 for op, _, a, z, _ in access), 'Wrong barrier accesses or a write to a protected cell')


def trace_worker(h, sites, poll, state, adm):
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE
    from unicorn.riscv_const import UC_RISCV_REG_PC

    cells = dict(start_word=[0x3e904708, 4], mode=[0x3e9046f8, 1], ready=[0x3e9046f0, 4],
                 peer_ready=[0x3e9046ec, 4], work=[0x3e90472c, 1], state=[state, 4],
                 parked=[state+20+4*3, 4], admission=[adm, 4])
    labels = {WORKER: 'worker-entry', STARTUP: 'startup-site', sites['startup']['target']: 'startup-body',
              poll: 'barrier-poll'}
    negative = not_taken(sites)
    need(len(set(labels) | set(negative.values())) == 4 + len(negative), 'Overlapping hart3 trace points')
    absent = {k: [a, 0] for k, a in negative.items()}
    pcs, access = [], []

    def snapshot():
        return {k: int.from_bytes(h.cpu.mem_read(a, z), 'little') for k, (a, z) in cells.items()}

    def step(vm, pc, size, _):
        pcs.append([labels[pc], pc, size, snapshot()])

    def hit(vm, pc, size, name):
        absent[name][1] += 1

    def mem(vm, op, a, z, v, _):
        if pcs and any(overlaps(a, z, cell) for cell in cells.values()):
            w = op == UC_MEM_WRITE
            access.append(['write' if w else 'read', vm.reg_read(UC_RISCV_REG_PC), a, z,
                           v & ((1 << (8*z))-1) if w else int.from_bytes(vm.mem_read(a, z), 'little')])

    before = snapshot()
    with hooks(h.cpu) as add:
        for pc in labels:
            add(UC_HOOK_CODE, step, begin=pc, end=pc)
        for name, pc in negative.items():
            add(UC_HOOK_CODE, hit, user_data=name, begin=pc, end=pc)
        add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, mem,
            begin=min(a for a, _ in cells.values())-7, end=max(a+z-1 for a, z in cells.values()))
        worker = h.worker(3)
    trace = dict(hart=3, sites=sites, cells=cells, before=before, after=snapshot(), pcs=pcs, access=access,
                 not_taken=absent, stopped_pc=poll)
    check_trace(trace, worker)
    return worker, trace


def check_strict(strict, samples):
    expected = [dict(flags=3, callbacks=[], words=list(frame), returned_stack='0x84020e00',
                     reads=[dict(offset=i, size=4) for i in (0, 4, 8)]) for frame in STRICT]
    need(strict == expected, 'Strict native denial events changed')
    need(samples == [dict(parked=[1]*8, admission=0)] * (2+len(STRICT)), 'Parking/admission not stable')


def native_boot(h, paths, prior, peer, plan, identity, sites, poll):
    read = h.cpu.mem_read
    h.check_hooks()
    h.hart = 0
    h.cpu.context_restore(h.fresh)
    pc = h.reset()
    need(pc == 0x8400420a and bytes(read(prior.BOOT+32, 48)) == bytes(read(prior.PLAN, 48)) == plan and
         bytes(read(peer.boot.SESSION, 8)) == identity, 'Reset did not adopt the loader plan/session')
    version = h.message([0x30, 10, 0])
    need(version['flags'] == 7 and version['words'][2] == 0x457 and not h.get32(peer.boot.SESSION+8) and
         not h.get32(peer.boot.SESSION+12), 'Wrong early version/session')
    fixture = h.message([0x30, 10, 0], address=peer.native.REQUEST)
    host = peer.control.Host(paths)
    discovered = peer.control.exchange(host, h)[0] == peer.control.ACCEPTED
    need(discovered, 'Session discovery failed')
    later = h.message([0x30, 10, 0])['words'][2]
    need(later == 0x457, 'Wrong version after discovery')
    setup = peer.boot.setup(h, run_clear=True)
    peer.control.advance(host, h)
    h.finish_coordinator()
    adm = prior.ADM+4
    workers = [h.worker(1), h.worker(2)]
    worker, trace = trace_worker(h, sites, poll, prior.STATE, adm)
    workers += [worker] + [h.worker(k) for k in range(4, 8)]
    h.on_core0()

    def sample():
        return dict(parked=[h.get32(prior.STATE+20+4*k) for k in range(8)], admission=h.get32(adm))

    samples = [sample()]
    queried = peer.control.exchange(host, h)[0] == peer.control.ACCEPTED
    need(queried, 'Parked query failed')
    samples.append(sample())
    strict = []
    for frame in STRICT:
        strict.append(h.message(list(frame)))
        samples.append(sample())
    check_strict(strict, samples)
    events = dict(workers=workers, setup=setup, parked=samples[0]['parked'], fixture_denial=fixture,
                  strict_denials=strict, version_before_discover=version)
    coordinator = dict(hart=0, reset_pc=hex(pc), discovered=discovered, queried=queried,
                       version_after_discover=later, plan_sha256=digest(plan), identity_sha256=digest(identity))
    return events, coordinator, trace, samples


def check_sandbox(root, stage_dir):
    group = next((s[3:] for s in Path('/proc/self/cgroup').read_text().splitlines() if s.startswith('0::')), '')
    need(group.startswith('/') and group != '/', 'Need a dedicated cgroup v2 service')
    cg = Path('/sys/fs/cgroup') / group.lstrip('/')
    maxmem = (cg / 'memory.max').read_text().strip()
    need(all(os.statvfs(p).f_flag & os.ST_RDONLY for p in ('/', root, stage_dir)) and maxmem.isdecimal() and
         0 < int(maxmem) <= MEMORY_MAX and (cg / 'memory.swap.max').read_text().strip() == '0',
         'Use the read-only memory-bounded no-swap launcher')


def inner(root, stage_dir):
    check_sandbox(root, stage_dir)
    from unicorn import UC_HOOK_CODE
    import reader_boot as rb

    need(Path(rb.__file__).resolve() == root / RESET / 'reader_boot.py', 'Wrong reset harness')
    inputs = rb.scoped('ingress_inputs', root / INGRESS)
    prior = rb.scoped('boot_candidate', root / DELIVERY)
    build = rb.scoped('stage_build', stage_dir)
    need(Path(inputs.ROOT).resolve() == root, 'Wrong ingress checkout')
    parent = inputs.parent
    image, peer = parent.image, prior.raw.composition
    _, ingress_id, original = rb.read_reference(root, parent)
    ref_bytes = (root / READER / 'READER_BOOT.json').read_bytes()
    need(digest(ref_bytes) == READER_ID, 'Unqualified reader receipt')
    ref = json.loads(ref_bytes)
    need(ref['events'] == original and ref['ingress_receipt'] == ingress_id, 'Reader/native reference mismatch')
    code, data, selected, ids, link = publication(build, image, ref)
    plan, identity = data[0x6300:0x6330], data[0x63a0:0x63a8]
    request, size = struct.unpack('<II', plan[40:48])
    need(size == 256 and request != peer.native.REQUEST and any(identity) and
         data[0x6380:0x6394] == bytes(20), 'Not the provisioned plan/session')

    # All ELF/symbol installs are those of the existing harness, before the raw copy.
    h, paths = rb.observers(root, parent, prior, request)
    poll = h.rv.symbols['npu_barrier_poll']
    need(hex(poll) == original['workers'][2]['pc'], 'Wrong barrier poll symbol')
    watches = []

    def watch(pc, n, expected=None):
        value = at(code, image.CODE, pc, n)
        d = digest(value)
        need(expected is None or d == expected, f'Wrong code identity at {pc:#x}')
        watches.append((pc, value))
        return d

    manifest = json.loads((parent.i['RAW'] / 'manifest.json').read_bytes())
    sites = gate_sites(manifest, selected, code, image.CODE, watch)
    watch(WORKER, 2)
    watch(poll, 2)
    watch(SITE, 4)
    watch(ENTRY, link['body_bytes'], link['body_sha256'])
    link['native_sha256'] = {k: watch(v, 8 if v == RESUME else 4) for k, v in ABSOLUTE.items()}
    link['primary_call_sha256'] = {hex(pc): watch(pc, 4) for pc in (0x8400e4e0, 0x8400e4ea)}
    reader = ref['reader']
    watch(reader['site'], 4, reader['detour_sha256'])
    watch(reader['entry'], reader['body_bytes'], reader['body_sha256'])
    for helper in reader['helpers'].values():
        watch(helper['address'], 4, helper['prefix_sha256'])

    cpu = h.cpu
    for addr, capacity, payload in ((image.CODE, image.CODE_LIMIT, code), (image.SRAM, 0x8000, data)):
        cpu.mem_write(addr, b'\xcc' * capacity)
        cpu.mem_write(addr, payload)
    cpu.ctl_remove_cache(image.CODE, image.CODE + image.CODE_LIMIT)
    need(bytes(cpu.mem_read(image.CODE, image.CODE_LIMIT)) == code.ljust(image.CODE_LIMIT, b'\xcc') and
         bytes(cpu.mem_read(image.SRAM, 0x8000)) == data.ljust(0x8000, b'\xcc'), 'Inexact fresh raw copy')
    stage_hits = dict(detour=0, linked_body=0)

    def count(vm, pc, size, name):
        stage_hits[name] += 1

    # Read-only coverage for the entire native reset and control exchange, not just hart3.
    with hooks(cpu) as add:
        add(UC_HOOK_CODE, count, user_data='detour', begin=SITE, end=SITE+3)
        add(UC_HOOK_CODE, count, user_data='linked_body', begin=ENTRY, end=ENTRY+link['body_bytes']-1)
        events, coordinator, trace, samples = native_boot(h, paths, prior, peer, plan, identity, sites, poll)
    need(not any(stage_hits.values()), 'Stage was entered during closed reset')
    need(events == original and rb.event_id(events) == rb.EVENT_ID, 'Native reset events diverged')
    for pc, value in watches:
        need(bytes(cpu.mem_read(pc, len(value))) == value, f'Code binding lost at {pc:#x}')
    h.check_hooks()
    return dict(schema='rx-stage-raw-reset/v1', **ids['consumer'], publication={'via': 'stage_build.published', **ids},
                parent_receipt=rb.PARENT_ID, ingress_receipt=ingress_id, reader_receipt=READER_ID,
                reader=reader, stage=link, coordinator=coordinator, events=events, compared=rb.event_id(events),
                hart3=trace, stage_hits=stage_hits, parked_samples=samples, admission=samples[-1]['admission'],
                pre_load_symbol_observers_only=True, post_load_elf=False, forced_ready=False, forced_irq=False,
                physical=False)


def run(root, stage_dir):
    script = Path(__file__).resolve()
    python = Path(sys.executable).absolute()
    need(not any(p.is_relative_to('/tmp') for p in (root, script, stage_dir, python, python.resolve())),
         'Keep inputs and launcher outside sandboxed /tmp')
    paths = [stage_dir] + [root / p for p in (RESET, READER, INGRESS, DELIVERY, 'tools', 'tests', 'tests/npu',
                                             '.local/npu-reset/python-lib')]
    cmd = ['systemd-run', '--user', '--wait', '--pipe', '--collect', f'--unit=w1700k-stage-reset-{os.getpid()}',
           '-p', 'Nice=19', '-p', 'CPUQuota=100%', '-p', 'MemoryMax=384M', '-p', 'MemorySwapMax=0',
           '-p', 'RuntimeMaxSec=1050', '--working-directory='+str(root),
           'taskset', '-c', str(min(os.sched_getaffinity(0))), 'bwrap', '--unshare-user', '--unshare-pid',
           '--unshare-net', '--unshare-uts', '--unshare-ipc', '--die-with-parent', '--ro-bind', '/', '/',
           '--dev', '/dev', '--proc', '/proc', '--size', str(112 << 20), '--tmpfs', '/tmp', '--chdir', str(root),
           '/usr/bin/env', '-i', 'HOME=/tmp', 'LC_ALL=C', 'PATH=/usr/local/bin:/usr/bin:/bin',
           'PYTHONPATH='+os.pathsep.join(map(str, paths)), 'NPU_EMULATION_TIMEOUT_US=120000000',
           str(python), '-B', str(script), '--root', str(root), '--stage-dir', str(stage_dir), '--inner']
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=1070)
    need(r.returncode == 0, 'Stage reset failed: ' + r.stderr[-5000:])
    rows = [s[7:] for s in r.stdout.splitlines() if s.startswith('RESULT ')]
    need(len(rows) == 1, 'No unique stage reset result')
    return json.loads(rows[0])


def receipt(path, result, write=False):
    raw = (json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + '\n').encode('utf-8')
    if write:
        with path.open('xb') as file:
            file.write(raw)
    else:
        need(path.read_bytes() == raw, 'Stage reset receipt changed')


def main():
    script = Path(__file__).resolve()
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', type=Path)
    p.add_argument('--stage-dir', type=Path)
    p.add_argument('--receipt', type=Path, default=script.with_name('STAGE_BOOT.json'))
    m = p.add_mutually_exclusive_group()
    m.add_argument('--write', action='store_true')
    m.add_argument('--compare', action='store_true')
    m.add_argument('--inner', action='store_true', help=argparse.SUPPRESS)
    args = p.parse_args()
    root = args.root or next((r for r in (Path.cwd(), *script.parents) if (r / STAGE / 'INTERFACES.md').is_file()), None)
    if root is None or not (root / STAGE / 'INTERFACES.md').is_file():
        p.error('supply --root pointing to the stage checkpoint checkout')
    root = root.resolve(strict=True)
    stage_dir = (args.stage_dir or root / STAGE).resolve(strict=True)
    if args.inner:
        print('RESULT ' + json.dumps(inner(root, stage_dir), sort_keys=True))
        return
    if args.write:
        need(not args.receipt.exists() and not args.receipt.is_symlink(), 'Receipt already exists')
    else:
        need(args.receipt.is_file(), 'Missing receipt; use --write for a new private receipt')
    result = run(root, stage_dir)
    receipt(args.receipt, result, args.write)
    print(json.dumps(dict(code=result['code'], parked=result['events']['parked'],
                          stage_hits=result['stage_hits'], admission=result['admission'], physical=False)))


if __name__ == '__main__':
    main()
