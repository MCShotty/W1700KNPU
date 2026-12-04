#!/usr/bin/env python3
"""Replay the experimental reader's loader publication and raw reset, offline.

Place in the reader checkpoint, or pass --root /path/to/checkout. --write
creates a new receipt only; --compare (the default) boots anew and compares it.
"""
import argparse
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

CK = Path('research/checkpoints')
READER = CK / '2026-12-04-rx-reader'
INGRESS = CK / '2026-12-04-rx-staging-ingress'
DELIVERY = CK / '2026-12-04-rx-delivery'
SITE, ENTRY = 0x8400c284, 0x84054400
HELPERS = ('rxr_enqueue', 'rxr_release', 'rxr_diagnostic')
EVENTS = ('workers', 'setup', 'parked', 'fixture_denial', 'strict_denials', 'version_before_discover')
EVENT_ID = '632537db6d9a9530274626b4f69efdc7593fa16a04cb5cc8c4f72d9598dcba43'
PARENT_ID = '08eb10bc64deba93e983e1f883a4b4315a7c74ffc707de254ef5f83ccba897a5'
SCHEMA = 'rx-reader-raw-reset/v1'


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(buf):
    return sha256(buf).hexdigest()


def event_id(events):
    return digest(json.dumps(events, sort_keys=True, separators=(',', ':')).encode())


def scoped(name, directory):
    expected = (directory / (name + '.py')).resolve(strict=True)
    spec = importlib.util.find_spec(name)
    need(spec and spec.origin and Path(spec.origin).resolve() == expected,
         f'Wrong {name} import; expected {expected}')
    return importlib.import_module(name)


def read_reference(root, parent):
    ingress_json = (root / INGRESS / 'BOOT.json').read_bytes()
    ingress = json.loads(ingress_json)
    original_json = (parent.i['PAIR'] / 'boot/rx-standard/result.json').read_bytes()
    original = json.loads(original_json)  # top-level events, unlike ingress BOOT.json
    events = {k: original[k] for k in EVENTS}
    need(digest(original_json) == ingress['parent_receipt'] == PARENT_ID and
         event_id(events) == ingress['compared'] == EVENT_ID and
         events == ingress['events'], 'Original reset identity mismatch')
    return ingress, digest(ingress_json), events


def read_link(path, meta):
    from elftools.elf.elffile import ELFFile

    with path.open('rb') as fd:
        elf = ELFFile(fd)
        need(elf.elfclass == 32 and elf.little_endian and elf['e_machine'] == 'EM_RISCV' and
             elf['e_type'] == 'ET_EXEC' and elf['e_entry'] == ENTRY, 'Wrong reader executable')
        symtab = elf.get_section_by_name('.symtab')

        def symbol(name):
            hits = symtab.get_symbol_by_name(name)
            need(hits and len(hits) == 1, 'Missing or ambiguous reader symbol: ' + name)
            return hits[0]

        f = symbol('w1700k_rx_read')
        need(type(f['st_shndx']) is int and f['st_value'] == ENTRY and
             f['st_info']['type'] == 'STT_FUNC', 'Wrong reader entry symbol')
        section = elf.get_section(f['st_shndx'])
        body = section.data()
        need(section['sh_addr'] == ENTRY and section['sh_flags'] == 6 and
             section['sh_type'] == 'SHT_PROGBITS' and 0 < f['st_size'] <= len(body) and
             meta['body_bytes'] in (len(body), body) and digest(body) == meta['body_sha256'],
             'Wrong linked reader section')
        targets = {}
        for name in HELPERS:
            s = symbol(name)
            need(s['st_shndx'] == 'SHN_ABS' and s['st_value'] == meta['symbols'][name],
                 'Wrong absolute reader helper: ' + name)
            targets[name] = s['st_value']
        return body, targets


def publish(reader_build, parent, ingress_pair, ref):
    image = parent.image
    with tempfile.TemporaryDirectory(dir='/tmp') as td:
        (_, (oldcode, olddata), (code, data)), proof = reader_build.published(Path(td))
    meta = proof['build']
    # Only the direct build promises a retained ELF. Read its symbols; never load it.
    with tempfile.TemporaryDirectory(dir='/tmp') as td:
        tmp = Path(td)
        _, (old_raw_code, old_raw_data), (raw_code, raw_data), link = reader_build.build(tmp)
        need(all(meta[k] == link[k] for k in ('code', 'data', 'site', 'entry', 'body_bytes',
                                             'body_sha256', 'symbols')), 'Publication and direct build differ')
        body, targets = read_link(tmp / 'reader.elf', meta)
    need((digest(oldcode), digest(old_raw_data), digest(olddata)) ==
         (ref['code'], ref['data_raw'], ref['data_published']) and oldcode == old_raw_code,
         'Published predecessor is not the qualified ingress pair')
    need(code == raw_code and digest(code) == meta['code'] and digest(raw_data) == meta['data'] and
         (meta['site'], meta['entry']) == (SITE, ENTRY), 'Wrong published reader build')
    off = image.DESCRIPTOR_OFFSET
    need(len(data) == len(raw_data) <= 0x8000 and data != raw_data and data != olddata and
         data[:off] == olddata[:off] and data[off:] == raw_data[off:],
         'Wrong provisioned reader DATA or matched descriptor')

    site, entry = SITE - image.CODE, ENTRY - image.CODE
    end = entry + len(body)
    jump = image.jal(SITE, ENTRY)
    need(jump == bytes.fromhex('6f80c417') and 0 <= site < site + 4 <= entry < end <= len(code) and
         len(oldcode) == len(code) <= image.CODE_LIMIT and
         code == oldcode[:site] + jump + oldcode[site+4:entry] + body + oldcode[end:],
         'Published CODE is not the ingress image with exactly the reader detour and section')

    watches = [(SITE, 4, digest(jump)), (ENTRY, len(body), digest(body))]
    helpers = {}
    for name, addr in targets.items():
        start, stop = addr - image.CODE, addr - image.CODE + 4
        need(not addr & 1 and 0 <= start < stop <= len(code) and
             (stop <= site or site+4 <= start) and (stop <= entry or end <= start) and
             code[start:stop] == oldcode[start:stop], 'Changed helper at ' + name)
        prefix = digest(oldcode[start:stop])
        helpers[name] = dict(address=addr, prefix_sha256=prefix)
        watches.append((addr, 4, prefix))
    for p, size in ((parent, 308), (ingress_pair, 358)):
        watches.extend(((p.ENTRY, size, p.BODY), (p.SITE, 4, digest(image.jal(p.SITE, p.ENTRY)))))
    reader = dict(site=SITE, entry=ENTRY, body_bytes=len(body), body_sha256=digest(body),
                  detour_sha256=digest(jump), helpers=helpers)
    return code, data, meta['data'], reader, watches


def observers(root, parent, prior, request):
    raw = parent.i['RAW'].resolve(strict=True)
    manifest = json.loads((raw / 'manifest.json').read_bytes())

    def physical(rel):
        path = (raw / (root / rel).relative_to(parent.i['LOGICAL'])).resolve(strict=True)
        need(path.is_relative_to(raw), 'Unbound observer file: ' + str(rel))
        return path

    files = {k: physical(rel) for k, rel in manifest['symbol_files'].items()}
    need(all(digest(p.read_bytes()) == manifest['components'][k]['sha256'] for k, p in files.items()) and
         all(digest(physical(p).read_bytes()) == want for p, want in manifest['host_inputs'].items()),
         'Observer/code source mismatch')
    paths = [physical(p) for p in manifest['host_files']] + [files['base']]
    parts = {k: p for k, p in files.items() if k not in {*prior.WIRE, 'cold-pages', 'rx-stats', 'cold-packets'}}
    h = prior.ProviderRequest(paths, parts, request=request)
    h.install(files['cold-pages'])
    h.install_rx(files['rx-stats'])
    h.install_packet(files['cold-packets'])
    for k, name in prior.WIRE.items():
        mod = prior.raw.tx_wire if k == 'cold-tx' else importlib.import_module(name)
        mod.install(h, files[k])
    gates = parent.image.symbols(files['cold-rings'])
    h.raw_cold_ring_gate = gates['w1700k_cold_ring_gate'], gates['w1700k_cold_ring_irq_window']
    return h, paths


def inner(root):
    cg = Path('/sys/fs/cgroup') / next(s[3:].lstrip('/') for s in Path('/proc/self/cgroup').read_text().splitlines()
                                      if s.startswith('0::'))
    limit = (cg / 'memory.max').read_text().strip()
    need(os.statvfs('/').f_flag & os.ST_RDONLY and (cg / 'memory.swap.max').read_text().strip() == '0' and
         limit.isdecimal() and int(limit) <= (384 << 20), 'Use the read-only, bounded no-swap launcher')
    inputs = scoped('ingress_inputs', root / INGRESS)
    ingress_pair = scoped('pair', root / INGRESS)
    prior = scoped('boot_candidate', root / DELIVERY)
    reader_build = scoped('reader_build', root / READER)
    need(Path(inputs.ROOT).resolve() == root, 'Wrong ingress checkout')
    parent = inputs.parent
    image, peer = parent.image, prior.raw.composition
    ref, ref_hash, original = read_reference(root, parent)
    code, data, raw_hash, reader, watches = publish(reader_build, parent, ingress_pair, ref)
    plan, identity = data[0x6300:0x6330], data[0x63a0:0x63a8]
    request, size = struct.unpack('<II', plan[40:48])
    need(size == 256 and any(identity) and request != peer.native.REQUEST and
         data[0x6380:0x6394] == bytes(20), 'Not the provisioned loader plan/session')

    h, paths = observers(root, parent, prior, request)
    cpu = h.cpu
    read = lambda addr, size: bytes(cpu.mem_read(addr, size))
    cpu.mem_write(image.CODE, b'\xcc' * image.CODE_LIMIT)
    cpu.mem_write(image.SRAM, b'\xcc' * 0x8000)
    cpu.mem_write(image.CODE, code)
    cpu.mem_write(image.SRAM, data)
    cpu.ctl_remove_cache(image.CODE, image.CODE + image.CODE_LIMIT)
    # Only native reset/host exchanges from here. No ZIP/ELF loading or guest state seeding.
    need(read(image.CODE, image.CODE_LIMIT) == code.ljust(image.CODE_LIMIT, b'\xcc') and
         read(image.SRAM, 0x8000) == data.ljust(0x8000, b'\xcc'), 'Post-copy memory is not exact')
    h.check_hooks()
    h.hart = 0
    cpu.context_restore(h.fresh)
    pc = h.reset()
    need(pc == 0x8400420a and read(prior.BOOT+32, 48) == read(prior.PLAN, 48) == plan and
         read(peer.boot.SESSION, 8) == identity, 'Hart 0 did not adopt the loader plan/identity')
    version = h.message([0x30, 10, 0])
    need(version['flags'] == 7 and version['words'][2] == 0x457 and
         not h.get32(peer.boot.SESSION+8) and not h.get32(peer.boot.SESSION+12), 'Invalid early version/session')
    denied = h.message([0x30, 10, 0], address=peer.native.REQUEST)
    host = peer.control.Host(paths)
    discovered = peer.control.exchange(host, h)[0] == peer.control.ACCEPTED
    need(discovered, 'Session discovery failed')
    later_version = h.message([0x30, 10, 0])['words'][2]
    need(later_version == 0x457, 'Lost version after discovery')
    setup = peer.boot.setup(h, run_clear=True)
    peer.control.advance(host, h)
    h.finish_coordinator()
    workers = [h.worker(k) for k in range(1, 8)]
    h.on_core0()
    queried = peer.control.exchange(host, h)[0] == peer.control.ACCEPTED
    need(queried, 'Parked query failed')
    parked = [h.get32(prior.STATE+20+4*k) for k in range(8)]
    need(parked == [1]*8 and h.get32(prior.ADM+4) == 0, 'Unexpected parking or admission')
    strict = [h.message(f) for f in ([0x10, 1, 1536], [0x12, 1, 1024], [0x1a, 1, 512])]
    admission = h.get32(prior.ADM+4)
    events = dict(workers=workers, setup=setup, parked=parked, fixture_denial=denied,
                  strict_denials=strict, version_before_discover=version)
    need(events == original and event_id(events) == EVENT_ID and admission == 0,
         'Raw reset or strict-denial trace diverged')
    for addr, size, want in watches:
        need(digest(read(addr, size)) == want, f'Code/ABI binding lost at {addr:#x}')
    h.check_hooks()
    coordinator = dict(hart=0, reset_pc=hex(pc), parked=parked[0], discovered=discovered, queried=queried,
                       version_after_discover=later_version, plan_sha256=digest(plan), identity_sha256=digest(identity))
    return dict(schema=SCHEMA, code=digest(code), data_raw=raw_hash, data_published=digest(data),
                parent_receipt=PARENT_ID, ingress_receipt=ref_hash, reader=reader, coordinator=coordinator,
                events=events, compared=event_id(events), pre_load_symbol_observers_only=True,
                post_load_elf=False, forced_ready=False, admission=admission, physical=False)


def run(root):
    script = Path(__file__).resolve()
    python = Path(sys.executable).absolute()
    need(not any(p.is_relative_to(Path('/tmp')) for p in (root, script, python)),
         'Keep the checkout, script and interpreter outside the sandboxed /tmp')
    paths = os.pathsep.join(str(root / p) for p in (READER, INGRESS, DELIVERY, 'tools', 'tests',
                                                  'tests/npu', '.local/npu-reset/python-lib'))
    cmd = ['systemd-run', '--user', '--wait', '--pipe', '--collect', '-p', 'Nice=19', '-p', 'CPUQuota=100%',
           '-p', 'MemoryMax=384M', '-p', 'MemorySwapMax=0', '-p', 'RuntimeMaxSec=1050',
           '--working-directory='+str(root), 'taskset', '-c', str(min(os.sched_getaffinity(0))),
           'bwrap', '--unshare-user', '--unshare-pid', '--unshare-net', '--unshare-uts', '--unshare-ipc',
           '--die-with-parent', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc',
           '--size', str(112 << 20), '--tmpfs', '/tmp', '--chdir', str(root),
           '/usr/bin/env', '-i', 'HOME=/tmp', 'LC_ALL=C', 'PATH=/usr/local/bin:/usr/bin:/bin',
           'PYTHONPATH='+paths, 'NPU_EMULATION_TIMEOUT_US=120000000', str(python), '-B', str(script),
           '--root', str(root), '--inner']
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=1070)
    need(res.returncode == 0, 'Reader reset failed: ' + res.stderr[-5000:])
    rows = [s[7:] for s in res.stdout.splitlines() if s.startswith('RESULT ')]
    need(len(rows) == 1, 'No unique reader reset result')
    return json.loads(rows[0])


def main():
    script = Path(__file__).resolve()
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', type=Path, help='checkout root (inferred if run inside it)')
    ap.add_argument('--receipt', type=Path, default=script.with_name('READER_BOOT.json'))
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument('--write', action='store_true', help='create a new receipt; never overwrite')
    mode.add_argument('--compare', action='store_true', help='replay and compare (default)')
    mode.add_argument('--inner', action='store_true', help=argparse.SUPPRESS)
    args = ap.parse_args()
    root = args.root or next((p for p in script.parents if (p / READER / 'INTERFACES.md').is_file()), None)
    if root is None or not (root / READER / 'INTERFACES.md').is_file():
        ap.error('supply --root pointing to the checkpoint checkout')
    root = root.resolve(strict=True)
    if args.inner:
        print('RESULT ' + json.dumps(inner(root), sort_keys=True))
        return
    before = None if args.write else args.receipt.read_bytes()
    result = run(root)
    output = (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()
    if args.write:
        with args.receipt.open('xb') as f:
            f.write(output)
    else:
        need(output == before, 'Reader reset receipt changed')
    print(json.dumps(dict(code=result['code'], parked=result['events']['parked'],
                          admission=result['admission'], physical=result['physical'])))


if __name__ == '__main__':
    main()
