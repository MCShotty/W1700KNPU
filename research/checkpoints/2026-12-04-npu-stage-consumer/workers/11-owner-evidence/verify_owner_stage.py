#!/usr/bin/env python3
"""Offline selected-owner evidence audit. Inputs are receipt bytes, not firmware.

python3 verify_owner_stage.py OWNER_STAGE.json OWNER.json READER_BOOT.json HART6.json
Optionally add --wire /path/to/proof/trial-01/wire.json [--require-wire].
"""
import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import NamedTuple

N = 339
POINTS = (1, 301, 312, 314, 337, 338, 339)
LAYOUT = {
    'start': [0x3e904708, 4], 'mode': [0x3e9046f8, 1], 'service': [0x3e9046f0, 4],
    'feature': [0x3e90472c, 1], 'budget': [0x3e9021f0, 2], 'fifo': [0x3e904594, 4],
    'producer': [0x3e902ac4, 2], 'consumer': [0x3e902a7a, 2], 'stats': [0x3e901f18, 4],
    'admission': [0x3e906104, 4],
}
RAM = (0x3e800000, 0x3e8c0000)  # half-open; check the whole read (s6:24-33)
SLOTS, STRIDE = 128, 12  # s6:27-30
COUNTERS = ('0x88', '0x98', '0x9c', '0xa0', '0xa4', '0xa8', '0xac', '0xb0', '0xb4',
            '0xb8', '0xbc', '0xc0')

# Independent semantic anchors from s3; never derived from supplied inputs at verification time.
# OWNER_PIN and RequestPin values were measured by the host from the frozen s3 fixture.
OWNER_PIN = 'e9f052440a62fdb030be2520a83463abaa47b2a73ec529bcdd6cfb5c16ef9889'
PIN = {
    'code': '3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b',
    'core': '8a040f3bef89fcfe4863e5b643ff6358895e036d89765be0caca76421b571b62',
    'data': '0d34c8c8107473ef747e31d0eae508bd509bdab2d5fde77657f52ab79ceb17cf',
    'loader': 'bf700bcb07f9d4646439cef5aa1cf38c9a8fc01bb3eaca98a2f06ce83dde2231',
    'lock': 'fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105',
    'pair': '52d0b81ef8709eec0b7b8990a659ae3c6e0495661ed256e3e5ea199e2daf1f54',
    'predecessor': 'f2225f0dfcd6369f5b4e732742897db7d0cad497e55c7ee66d1d8a7d6bc2e446',
    'published_data': '63629ad618cbadad12e7a83d1d10be31574d211f0e370224a3057191c44ab0d6',
    'radio': '257f54d17723c75dd3508550e838f73b12e5459d9c5ef446a8fb0e693b2e525d',
}
RECEIPTS = {
    'prior_joint': '36ba984d0120d04f992dce1842f95eac10c8b3fb743e36b64aa8245b42dc7ad7',
    'constructor': '5f7703a3fd9280ede210f3676b11560e05ff4c8dc7f69b52d9c31c65f5421f6b',
    'observer': '28e2f3d962b822340330a977654db72048fcc7806322b1b6d1b42b614b3e4790',
    'budget': 'e3dceb4400b18494cf10a4cf6a13ec487ee90db750386f312cff96c28bc3c8a6',
    'wire339': 'fef062c77a8b40dfd78c51b2546fe6103c6c7feaadf7caf65c9a5634948558f5',
}
TABLE = dict(descriptor_pool=0x2ce4, host_rx0_cache=0x4710, host_rx1_cache=0x470c,
             indication_ack=0x4610, indication_regs=0x2a9c, indication_ring=0x2aa0,
             primary0=0x2aa8, primary1=0x1f48, recycle_list=0x4634, source_pool=0x396c,
             special_address_table=0x458c, staging0=0x45a0, staging1=0x4594,
             stats0=0x1f04, stats1=0x1f18, stats_other=0x1f08)


class RequestPin(NamedTuple):
    length: int  # decoded bytes, including all padding
    sha256: str


# s3:58-185. None denotes a between-wire sample; other entries are after that wire, flags 7.
STEPS = (
    (4, dict(source_pool=2315255808),
     RequestPin(12, 'b883df7703600bb3a3d9b7a4a767625cb29d6eb641ef7fc493235af7a427d409')),
    (6, dict(descriptor_pool=2428559360),
     RequestPin(12, '70d996fe692059c8afe7f76cb995fa648516c536f0b64cff0d52623c22f9637d')),
    (10, dict(recycle_list=1049271408, stats_other=1048973408), None),
    (300, dict(special_address_table=1124294656),
     RequestPin(256, '22c05f1c77f34ff1ad7b3a5770e715e1654f69f98ab76c88dcbcd91af859a8d6')),
    (304, dict(primary0=1049256000, staging0=1049268336, stats0=1048973536),
     RequestPin(80, 'ebc58917f857e725048c756107149b79d11cb26f6fa333a25ef3add9abeda0bf')),
    (305, dict(primary1=1049262168, staging1=1049269872, stats1=1048974560),
     RequestPin(80, '170f69b5557f8c175a458f9f34281401486483bf83e6ebee2e569a9807cc79c8')),
    (312, dict(indication_regs=536911936),
     RequestPin(80, 'e111c29ff496eb9ae3b21473e90fcbb9f6b4a84bda4807978d897d349966d9ca')),
    (313, dict(indication_ring=1048797248),
     RequestPin(80, '46466edcd612359661448a581c88ea9d5c7ec00af70500433d383c38fcf594b7')),
    (314, dict(indication_ack=536911952),
     RequestPin(80, 'cdaf01d48cdf2f6e68807d7b2d78228ee7fa44539dc13f6c221686f51aa7bb9e')),
)
HANDOFF = (
    ('msdu0', 511897664, 869792, 8448, 255, 2197860352, 256),
    ('msdu1', 511901760, 869808, 8704, 511, 2208710656, 512),
    ('msdu2', 511909952, 869824, 9216, 1023, 2208727040, 1024),
    ('rro-ind', 511926336, 41024, 1536, 1535, 2208694272, 1536),
    ('rro0', 511799328, 869760, 9728, 1535, 2197979136, 1536),
    ('rro2', 511938624, 886112, 9216, 1023, 2198011904, 1024),
    ('tx0', 511955040, 885840, 1024, 0, 2198077440, 1024),
    ('tx1', 511823936, 869408, 512, 0, 2208825344, 512),
)
BOOT_PIN = 'a58b87520cb7b95969e407fdc69526a59840648f705b3f19bbf12b6a24f0d975'  # s5:33


class Rejection(ValueError):
    pass


def need(ok, path, reason):
    if not ok:
        raise Rejection(f'{path}: {reason}')


def keys(d, fields, path):
    need(type(d) is dict, path, 'expected an object')
    fields = set(fields)
    missing, extra = fields - d.keys(), d.keys() - fields
    need(not (missing or extra), path, f'missing {sorted(missing)}, unexpected {sorted(extra)}')


def exact(value, wanted, path):
    if type(wanted) is RequestPin:
        hexbytes(value, path, length=wanted.length)
        need(digest(bytes.fromhex(value)) == wanted.sha256, path, 'decoded request SHA-256 mismatch')
        return
    need(type(value) is type(wanted), path, f'expected {type(wanted).__name__}, got {type(value).__name__}')
    if type(wanted) is dict:
        keys(value, wanted, path)
        for k in wanted:
            exact(value[k], wanted[k], f'{path}.{k}')
    elif type(wanted) is list:
        need(len(value) == len(wanted), path, f'expected {len(wanted)} items, got {len(value)}')
        for i, (a, b) in enumerate(zip(value, wanted)):
            exact(a, b, f'{path}[{i}]')
    elif value != wanted:
        raise Rejection(f'{path}: expected {repr(wanted)[:240]}; got {repr(value)[:240]}')


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(raw, path):
    def unique(items):
        d = {}
        for k, v in items:
            need(k not in d, path, f'duplicate key {k!r}')
            d[k] = v
        return d

    def bad_number(s):
        raise Rejection(f'{path}: non-integer number {s}')

    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=unique,
                          parse_float=bad_number, parse_constant=bad_number)
    except Rejection:
        raise
    except (ValueError, RecursionError) as e:
        raise Rejection(f'{path}: invalid JSON: {e}') from e


def uint(v, bits, path):
    need(type(v) is int and 0 <= v < (1 << bits), path, f'expected unsigned {bits}-bit integer')


def hexbytes(v, path, length=None, empty=False):
    need(type(v) is str and len(v) % 2 == 0 and (v or empty) and
         (length is None or len(v) == length * 2) and re.fullmatch('[0-9a-f]*', v),
         path, 'expected lower-case byte hex' + ('' if length is None else f' ({length} bytes)'))


def owner_reference():
    """Expected OWNER structure, with RequestPin leaves for the wire request bytes."""
    reset = dict.fromkeys(TABLE, 0)
    state, changes = reset.copy(), []
    for n, updates, request_pin in STEPS:
        row = (dict(where='between', before_serial=n) if request_pin is None else
               dict(where='wire', serial=n, request=request_pin, flags=7))
        changes.append(dict(row, changed={k: [state[k], v] for k, v in updates.items()}))
        state.update(updates)
        if n == 300:
            at301 = state.copy()
    handoff = {name: dict(native_bus=bus, radio_offset=off, radio_readback=bus,
                          registers=[bus, arg, mask, 0], retained_host_dma=host, size=size)
               for name, bus, off, arg, mask, host, size in HANDOFF}
    return dict(RECEIPTS, pin=PIN.copy(), after_reset=reset, after_301=at301, after_339=state,
                changes=changes, handoff=handoff, wire_table_offsets=TABLE.copy(),
                parked=[1]*8, drain=[0]*13, admission=0, matched_replies=N, hardware=False)


def check_wire(raw, owner):
    exact(digest(raw), owner['wire339'], 'wire.json.sha256')
    rows = decode(raw, 'wire.json')
    need(type(rows) is list and len(rows) == N, 'wire.json', f'expected {N} rows')
    for n, row in enumerate(rows, 1):
        p = f'wire.json row {n}'
        need(type(row) is list and len(row) == 4, p, 'expected [serial,request,flags,reply]')
        exact(row[0], n, p + '.serial')
        hexbytes(row[1], p + '.request')
        uint(row[2], 32, p + '.flags')
        hexbytes(row[3], p + '.reply', empty=True)
    for event in owner['changes']:
        if event['where'] == 'wire':
            n = event['serial']
            exact(rows[n-1][:3], [n, event['request'], event['flags']], f'wire.json row {n} vs OWNER')


def check_cold(boot_raw, hart_raw):
    exact(digest(boot_raw), BOOT_PIN, 'READER_BOOT.json.sha256')
    boot = decode(boot_raw, 'READER_BOOT.json')
    for k, v in dict(schema='rx-reader-raw-reset/v1', admission=0, forced_ready=False,
                     physical=False, post_load_elf=False, pre_load_symbol_observers_only=True).items():
        exact(boot[k], v, f'READER_BOOT.{k}')
    exact(boot['events']['parked'], [1]*8, 'READER_BOOT.events.parked')
    workers = {w['hart']: w for w in boot['events']['workers']}
    exact(sorted(workers), list(range(1, 8)), 'READER_BOOT.worker harts')
    for n in (3, 6):
        exact(workers[n]['pc'], '0x840400b2', f'READER_BOOT.hart{n}.pc')
        exact(workers[n]['parked'], 1, f'READER_BOOT.hart{n}.parked')
        exact(workers[n]['entry_from_early_wait'], False, f'READER_BOOT.hart{n}.entry_from_early_wait')
    exact(workers[3]['startup_site'], '0x8400e440', 'READER_BOOT.hart3.startup_site')
    need('0x8400e3fc' in workers[3]['native_entry_sites_observed'], 'READER_BOOT.hart3', 'missing worker entry')

    # s7: separate cold poller observation. The bit read is not admission.
    before, after = [0, 0, 0, 1, 0], [0, 0, 0, 1, 1]
    cells = [LAYOUT['service'][0], 0x3e9046ec, LAYOUT['admission'][0], 0x3e906000, 0x3e90602c]
    poll = 0x840400b2
    sites = {f'gate_core6_{name}': dict(site=pc, target=target, hook=hook,
                                       target_prefix='130101f82320110023225100')
             for name, pc, target, hook in (
                 ('startup', 0x8400cd3e, 0x84045fec, '6f90e32a'),
                 ('outer', 0x8400cd8a, 0x840460f8, '6f90e336'),
                 ('retry', 0x8400cd9e, 0x84046204, '6f906346'))}
    h = decode(hart_raw, 'HART6.json')
    exact(h, dict(boot_sha256=BOOT_PIN, hart=6, worker=workers[6], sites=sites,
                  stopped_pc=poll, pcs=[['poller-entry', 0x8400cd1a, 2, before],
                                        ['gate_core6_startup', sites['gate_core6_startup']['site'], 4, before],
                                        ['gate_core6_startup-body', sites['gate_core6_startup']['target'], 4, before],
                                        ['barrier-poll', poll, 2, before]],
                  cells=cells, before=before, after=after,
                  access=[['read', poll, cells[3], 4, 1], ['write', 0x84040106, cells[4], 4, 1]],
                  admission=0, physical=False, reader_calls=0, ready_forced=False,
                  scope='fresh reader candidate cold reset; checked startup gate, not subsequent live hardware setup'),
          'HART6')
    return dict(scope='reader candidate cold reset, not the selected owner session',
                boot_sha256=BOOT_PIN, hart6_sha256=digest(hart_raw),
                code=boot['code'], data_raw=boot['data_raw'], data_published=boot['data_published'],
                hart3_startup=workers[3]['startup_site'], hart3_stopped=workers[3]['pc'],
                hart6_access=h['access'], hart6_reader_calls=h['reader_calls'],
                hart6_parked=[h['before'][4], h['after'][4]], service=h['after'][0], admission=h['admission'])


def snapshot(s, path, images):
    keys(s, ('cells', 'fifo', 'counters'), path)
    c = s['cells']
    keys(c, LAYOUT, path + '.cells')
    for k, (_, width) in LAYOUT.items():
        uint(c[k], 8*width, f'{path}.cells.{k}')
    exact(c['admission'], 0, path + '.cells.admission')
    f, stats = s['fifo'], s['counters']
    if RAM[0] <= c['fifo'] <= RAM[1] - SLOTS*STRIDE:
        for k in ('producer', 'consumer'):
            need(c[k] < SLOTS, f'{path}.cells.{k}', 'configured FIFO index must be 0..127')
        p = path + '.fifo'
        keys(f, ('sha256', 'first', 'last', 'owned'), p)
        hexbytes(f['sha256'], p + '.sha256', 32)
        for k in ('first', 'last'):
            hexbytes(f[k], f'{p}.{k}', STRIDE)
        ends = sum(bytes.fromhex(f[k])[8] & 1 for k in ('first', 'last'))
        need(type(f['owned']) is int and ends <= f['owned'] <= ends + SLOTS - 2,
             p + '.owned', 'count impossible given slot 0/127 byte +8 bit 0')
        old, origin = images.setdefault(f['sha256'], (f, p))
        exact(f, old, f'{p} (same image digest as {origin})')
    else:
        exact(f, None, path + '.fifo (pointer outside sample window)')
    if RAM[0] <= c['stats'] <= RAM[1] - 0xc4:
        keys(stats, COUNTERS, path + '.counters')
        for k, v in stats.items():
            uint(v, 32, f'{path}.counters.{k}')
    else:
        exact(stats, None, path + '.counters (pointer outside sample window)')


def gates(c):
    return dict(startup=(c['start'] != 0 and c['mode'] == 3 and c['service'] != 0),
                outer_mode=(c['mode'] == 3), staging_feature=(c['feature'] == 1))


def delta(before, after):
    def diff(a, b):
        return {k: [a[k], v] for k, v in b.items() if a[k] != v}
    out = {'cells': diff(before['cells'], after['cells'])}
    for k in ('fifo', 'counters'):
        a, b = before[k], after[k]
        if a != b:
            out[k] = diff(a, b) if a is not None and b is not None else [a, b]
    return {k: v for k, v in out.items() if v}


def stage_timeline(stage, owner):
    points = stage['points']
    keys(points, map(str, POINTS), 'points')
    images = {}
    for n, pair in points.items():
        keys(pair, ('before', 'after'), f'points.{n}')
        for phase, s in pair.items():
            snapshot(s, f'points.{n}.{phase}', images)
    snapshot(stage['terminal'], 'terminal', images)

    changes = stage['changes']
    need(type(changes) is list and len(changes) <= 2*N-1, 'changes', 'expected a change list of at most 677 entries')
    log, prev = {}, (1, 0)
    for i, row in enumerate(changes):
        p = f'changes[{i}]'
        key = 'before_serial' if type(row) is dict and 'before_serial' in row else 'serial'
        keys(row, (key, 'observed'), p)
        n = row[key]
        need(type(n) is int and 1 <= n <= N, f'{p}.{key}', 'expected serial 1..339')
        at = (n, int(key == 'serial'))
        need(at > prev, p, 'out of order, duplicate phase, or before first wire')
        snapshot(row['observed'], p + '.observed', images)
        log[at], prev = (p, row['observed']), at

    table = owner['after_reset'].copy()
    olog = {(r['serial'], 1) if r['where'] == 'wire' else (r['before_serial'], 0): r['changed']
            for r in owner['changes']}
    installed, events = {}, []
    initial = current = points['1']['before']
    first_pass = dict.fromkeys(gates(initial['cells']))

    def bind(s, path):
        for sk, ok in (('fifo', 'staging1'), ('stats', 'stats1')):
            exact(s['cells'][sk], table[ok], f'{path}.cells.{sk} (OWNER.{ok})')
        for gate, passes in gates(s['cells']).items():
            if passes and first_pass[gate] is None:
                first_pass[gate] = path

    for n in range(1, N+1):
        for phase, suffix in enumerate(('before', 'after')):
            at, label = (n, phase), f'{n}.{suffix}'
            if at in olog:
                for k, (a, b) in olog[at].items():
                    exact(table[k], a, f'OWNER.{label}.{k}.old')
                    table[k], installed[k] = b, label
            if at in log:
                p, observed = log[at]
                need(current != observed, p, 'redundant change (no sampled difference)')
                events.append(dict(at=label, **delta(current, observed), gates=gates(observed['cells'])))
                current = observed
            if n in POINTS:
                exact(points[str(n)][suffix], current, f'points.{label} vs replay')
            if (n, phase) in ((301, 1), (339, 1)):
                exact(table, owner[f'after_{n}'], f'OWNER.after_{n} vs replay')
            bind(current, label)

    # A new sample after owner.inner() (s4:54-59), NOT a wire event.
    bind(stage['terminal'], 'terminal')
    return dict(initial=initial, terminal=stage['terminal'], anchor_serials=list(POINTS),
                reconstructed_wire_boundaries=2*N, changes=events,
                after_339_to_terminal=delta(current, stage['terminal']),
                gate_first_sample_passing=first_pass, terminal_gates=gates(stage['terminal']['cells'])), installed


def verify(stage_raw, owner_raw, boot_raw, hart_raw, wire_raw=None):
    """Return a report or raise Rejection; no filesystem access in this API."""
    owner = decode(owner_raw, 'OWNER.json')
    exact(owner, owner_reference(), 'OWNER')
    # Diagnose changed fields first; then require the exact frozen file bytes.
    owner_sha256 = digest(owner_raw)
    exact(owner_sha256, OWNER_PIN, 'OWNER.json.sha256')
    if wire_raw is not None:
        check_wire(wire_raw, owner)
    cold = check_cold(boot_raw, hart_raw)
    stage = decode(stage_raw, 'OWNER_STAGE.json')
    links = dict(source_lock=owner['pin']['lock'], wire_sha256=owner['wire339'],
                 owner_sha256=owner_sha256, matched_replies=N, layout=LAYOUT,
                 parked=owner['parked'], drain=owner['drain'], admission=owner['admission'],
                 experimental=False, hardware=False)
    keys(stage, (*links, 'changes', 'points', 'terminal'), 'OWNER_STAGE')
    for k, v in links.items():
        exact(stage[k], v, f'OWNER_STAGE.{k}')
    trace, installed = stage_timeline(stage, owner)
    config = dict(ram={}, posted_mmio_addresses={}, other_programmed={}, unconfigured=[])
    for k, v in owner['after_339'].items():
        if not v:
            config['unconfigured'].append(k)
            continue
        kind = ('ram' if RAM[0] <= v < RAM[1] else 'posted_mmio_addresses'
                if k in ('indication_regs', 'indication_ack') else 'other_programmed')
        config[kind][k] = dict(cell=hex(0x3e900000 + TABLE[k]), value=hex(v), at=installed[k])
    return dict(
        status='consistent',
        pins=dict(owner_sha256=links['owner_sha256'], selection=owner['pin'], receipts=RECEIPTS.copy(),
                  claimed_matched_replies=N, checked_transcript_rows=N if wire_raw is not None else 0),
        selected_configuration=config, cold_reader=cold, stage=trace,
        assessment=dict(owner_parked=stage['parked'], serving='not demonstrated',
                        ready='not observed: admission is zero in all samples',
                        drain={'terminal_words': stage['drain'], 'status': 'no drain recorded'},
                        irq='not measured; posted addresses and reply flags do not prove delivery'),
        limits=[
            ('Frozen transcript bytes and row structure checked; native replies were not rerun.'
             if wire_raw is not None else
             'Receipt-only wire binding. Supply the pinned trial-01/wire.json to check bytes and all rows.'),
            'Other identity digests are pinned receipt fields, not hashes recomputed from firmware or parent artifacts.',
            'Changes are sampled differences, not writes or proof of command causality; omitted events carry the preceding sampled value.',
            'Native value tests: startup start!=0/mode==3/service!=0 (e440..e456); outer mode==3 (e4d4); feature==1 (e514). Passing is not entering a worker.',
            'FIFO: 128 x 12 bytes; ownership is byte +8 bit 0, not inferred from cursor equality. No raw ring, only its claimed hash, endpoints and count.',
            'Budget is the configured halfword for gather/retry, not remaining work. Counter/cursor differences do not identify their writer or prove disposal/publication.',
            'The cold reader and parked selected owner are distinct scopes. This report does not validate a consumer image or an admission, packet, drain, or IRQ path.',
        ])


def read_file(name):
    p = Path(name)
    need(p.is_file(), str(p), 'expected a local regular evidence file')
    limit = 16 << 20
    with p.open('rb') as f:
        raw = f.read(limit + 1)
    need(len(raw) <= limit, str(p), 'evidence exceeds 16 MiB')
    return raw


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name in ('stage', 'owner', 'boot', 'hart6'):
        ap.add_argument(name, help=f'{name} receipt path')
    ap.add_argument('--wire', help='selected proof/trial-01/wire.json (original bytes)')
    ap.add_argument('--require-wire', action='store_true', help='reject receipt-only wire binding')
    args = ap.parse_args(argv)
    try:
        need(not args.require_wire or args.wire is not None, '--wire', 'required for transcript verification')
        report = verify(*(read_file(getattr(args, k)) for k in ('stage', 'owner', 'boot', 'hart6')),
                        wire_raw=read_file(args.wire) if args.wire else None)
    except (Rejection, OSError) as e:
        print(json.dumps(dict(status='rejected', error=str(e),
                              action='Check the named file, field or phase against the selected evidence.')))
        return 1
    print(json.dumps(report, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
