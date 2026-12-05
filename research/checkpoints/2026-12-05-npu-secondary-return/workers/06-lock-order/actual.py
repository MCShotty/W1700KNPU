"""Read-only audit of the W27 public secondary return and passive stops.

CODE is decoded, never run. Event rows come only from the hosted receipts and
replay index. Applying recorded writes in private Python buffers is a check of
the photos, not a source of execution evidence.
"""

import hashlib
import json
import os
from pathlib import Path
import re
from dataclasses import dataclass


BASE = 0x84000000
PUBLIC, CALL, HOOK, JOIN, TAIL, POP = (
    0x84004D0E, 0x84004D1E, 0x84004D22, 0x84004D5A, 0x84004D7C, 0x84004D80
)
ACQUIRE, RELEASE, LOCK_END = 0x840064B4, 0x8400651C, 0x8400655C
SELECT, BODY, LINK = 0x84059800, 0x8405981C, 0x46510010
CURSOR_SH = 0x84004D6E
RAM, SEM, GP = 0x3E900000, 0x1EC03000, 0x3E9013A8
CURSOR, TAB, TOTAL = GP + 0x7D8, GP + 0x7E0, GP + 0x7E4
DESC, CONSUMER, REG_CURSOR = GP + 0x800, 0x3E901BA4, GP + 0x7EC
STATS_PTR, STATS, REQUEST = 0x3E901F08, 0x3E904000, SEM + 0x1F4
N, R = 0x4000, 0x7000
SIDES = ('parent', 'child')
PINS = {
    'parent': '633ffee99d979972924b0df35c8d41af48395c3f19cc79b1301bbed55740d91a',
    'child': '6114c8d663a9a7269f5bbbb4b0b4ab2b8bba568954669105448c647bf3041f71',
}
HARTS = (0, 1, 2, 3, 4, 7)
CATEGORIES = {
    'empty': (33, 1, 0), 'middle': (16, 7, 257),
    'last': (N - 1, 5, N - 1), 'last-room': (N - 2, N - 1, N - 2),
}
CUTS = ('status', 'table', 'total', 'stat', 'cursor', 'release')
BODY_PCS = {
    'parent': (0x84004D26, 0x84004D2C, 0x84004D30, 0x84004D40,
               0x84004D44, 0x84004D4C, 0x84004D54, 0x84004D58),
    'child': (0x8405981E, 0x84059822, 0x84059826, 0x8405982E,
              0x8405983A, 0x8405983E, 0x84059844, 0x84059848),
}


class AuditError(ValueError):
    """A required evidence check failed."""


def _need(ok, message):
    if not ok:
        raise AuditError(message)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _is_pin(value):
    return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value) is not None


def _path(var):
    value = os.environ.get(var)
    _need(bool(value), f'{var} is not configured')
    return Path(value)


def _read_json(path, expected=None):
    data = path.read_bytes()
    pin = _sha(data)
    _need(expected is None or pin == expected, f'{path.name}: digest mismatch')
    return json.loads(data), pin


def _scan(image, start, end):
    """Return instruction starts and (length, word) within a pinned CODE window."""
    pc = start
    result = {}
    while pc < end:
        off = pc - BASE
        _need(0 <= off and pc + 2 <= end and off + 2 <= len(image), 'truncated CODE')
        lo = int.from_bytes(image[off:off + 2], 'little')
        n = 4 if lo & 3 == 3 else 2
        _need(lo & 0x1F != 0x1F and pc + n <= end and off + n <= len(image),
              'unexpected CODE instruction length')
        result[pc] = (n, int.from_bytes(image[off:off + n], 'little'))
        pc += n
    return result


def _jal(insn, pc):
    n, word = insn
    if n != 4 or word & 0x7F != 0x6F:
        return None
    imm = ((word >> 31) << 20) | (((word >> 12) & 0xFF) << 12)
    imm |= (((word >> 20) & 1) << 11) | (((word >> 21) & 0x3FF) << 1)
    return (word >> 7) & 31, pc + (imm - (1 << 21) if imm & (1 << 20) else imm)


def _memop(insn):
    n, word = insn
    funct3 = (word >> (13 if n == 2 else 12)) & 7
    if n == 2:  # RV32 C.LW/C.SW (including stack-relative forms)
        return {2: ('r', 4), 6: ('w', 4)}.get(funct3) if word & 3 in (0, 2) else None
    if word & 0x7F == 0x03:
        return {0: ('r', 1), 1: ('r', 2), 2: ('r', 4), 4: ('r', 1), 5: ('r', 2)}.get(funct3)
    if word & 0x7F == 0x23:
        return {0: ('w', 1), 1: ('w', 2), 2: ('w', 4)}.get(funct3)
    return None


def _code(pair):
    build = pair['build']  # The loader's row named 'parent' is not the W26 CODE pin.
    _need((build['parent_code'], build['code']) == (PINS['parent'], PINS['child']),
          'PAIR: not the published W26/W27 direct CODE pair')
    images = {s: _path(f'W27_{s.upper()}_CODE').read_bytes() for s in SIDES}
    for side, image in images.items():
        _need(_sha(image) == PINS[side], f'{side}: wrong CODE digest')

    def span(image, start, end):
        return image[start - BASE:end - BASE]

    parent, child = (images[s] for s in SIDES)
    _need(span(parent, HOOK, HOOK + 4) == bytes.fromhex('9387017e'), 'parent displaced instruction')
    for lo, hi in ((PUBLIC, HOOK), (HOOK + 4, POP), (ACQUIRE, LOCK_END)):
        _need(span(parent, lo, hi) == span(child, lo, hi), 'native entry/frame/helper bytes changed')
    for name, pc, length in (('.put_hook', HOOK, 4), ('.put_select', SELECT, 28), ('.put_text', BODY, 56)):
        section = build['sections'][name]
        _need((section['pc'], section['bytes'], section['sha256']) ==
              (pc, length, _sha(span(child, pc, pc + length))), f'{name}: CODE section mismatch')

    all_insns = {}
    for side, image in images.items():
        insns = _scan(image, PUBLIC, POP)
        insns.update(_scan(image, ACQUIRE, LOCK_END))
        links = [(CALL, 1, ACQUIRE), (TAIL, 0, RELEASE)]
        if side == 'child':
            insns.update(_scan(image, SELECT, BODY + 56))
            links += [(HOOK, 0, SELECT), (SELECT + 8, 1, BODY), (SELECT + 16, 0, JOIN)]
        for pc, rd, target in links:
            _need(pc in insns and _jal(insns[pc], pc) == (rd, target), f'{side}: bad link at {pc:#x}')
        _need(insns[CURSOR_SH][0] == 4 and _memop(insns[CURSOR_SH]) == ('w', 2),
              f'{side}: native cursor instruction is not SH')
        for lo, hi in ((ACQUIRE, RELEASE), (RELEASE, LOCK_END)):
            _need(any(lo <= pc < hi and insn in ((2, 0x8082), (4, 0x00008067))
                      for pc, insn in insns.items()), f'{side}: helper has no native ra return at {lo:#x}')
        all_insns[side] = insns
    return all_insns


class _Photos:
    def __init__(self, root):
        self.root = root
        self.cache = {}

    def load(self, refs, small, regular, where):
        sizes = {small - 256: 0x9000, regular - 256: 0xF000}
        bases = {RAM, SEM, *sizes}
        _need(len(bases) == 4 and set(refs) == {hex(base) for base in bases},
              f'{where}: wrong photograph region set')
        result = {}
        end = 0
        for base in sorted(bases):
            pin = refs[hex(base)]
            _need(_is_pin(pin), f'{where}: invalid region digest')
            if pin not in self.cache:
                data = (self.root / 'blobs' / pin).read_bytes()
                _need(_sha(data) == pin, f'{where}: bad region digest at {base:#x}')
                self.cache[pin] = data
            buf = self.cache[pin]
            _need(end <= base and base % 4096 == 0 and len(buf) > 0 and len(buf) % 4096 == 0
                  and base + len(buf) <= 1 << 32 and len(buf) == sizes.get(base, len(buf)),
                  f'{where}: invalid photograph extent at {base:#x}')
            result[base] = buf
            end = base + len(buf)
        return result


def _locate(regions, address, n, where):
    for base, buf in regions.items():
        off = address - base
        if 0 <= off and off + n <= len(buf):
            return base, off
    raise AuditError(f'{where}: access outside complete non-stack photos at {address:#x}')


def _read(regions, address, n, where):
    base, off = _locate(regions, address, n, where)
    return int.from_bytes(regions[base][off:off + n], 'little')


@dataclass(frozen=True)
class _Scene:
    hart: int
    small: int
    regular: int
    slot: int
    held: int
    stats: bool


def _setup(photos, row, record, hart, placement, stats, category, where):
    slot, occupied, held = CATEGORIES[category]
    _need(record['hart'] == hart and record['placement'] is placement and record['statistics'] is stats
          and (record['old_slot'], record['resident'], record['held_id']) == (slot, occupied, held)
          and (row['slot'], row['occupied'], row['held']) == (slot, occupied, held),
          f'{where}: scene metadata mismatch')
    small, regular, regular_slot = row['small'], row['regular'], row['regular_slot']
    _need(all(type(x) is int for x in (small, regular, regular_slot)) and 0 <= regular_slot < R,
          f'{where}: invalid table metadata')
    _need(row['before'] == record['before'], f'{where}: public before hashes differ')
    before = photos.load(row['before'], small, regular, where)
    consumer = (slot - occupied) % N
    for address, width, value in ((TAB, 4, small), (CURSOR, 2, slot), (CONSUMER, 2, consumer),
                                  (DESC, 4, 0x1D), (STATS_PTR, 4, STATS if stats else 0),
                                  (REG_CURSOR, 2, regular_slot)):
        _need(_read(before, address, width, where) == value, f'{where}: wrong initial field at {address:#x}')
    residents = {_read(before, small + 2 * ((consumer + i) % N), 2, where) for i in range(occupied)}
    _need(len(residents) == occupied and max(residents) < N and held not in residents,
          f'{where}: invalid resident arc or held ID already resident')
    return _Scene(hart, small, regular, slot, held, stats), before


def _steps(s, side):
    """Shape constraints only. Values and state changes come from the observations."""
    p = BODY_PCS[side]
    steps = [
        ('acquire descriptor', 0x840064C0, 'r', DESC, 4),
        ('request', 0x840064F2, 'w', REQUEST, 4),
        ('status', 0x840064F4, 'r', None, 4),
        ('table pointer', p[0], 'r', TAB, 4),
        ('old cursor', p[1], 'r', CURSOR, 2),
        ('old total', p[2], 'r', TOTAL, 4),
        ('stat pointer', p[3], 'r', STATS_PTR, 4),
        ('table', p[4], 'w', s.small + 2 * s.slot, 2),
        ('total', p[5], 'w', TOTAL, 4),
    ]
    if s.stats:
        steps += [('old stat', p[6], 'r', STATS + 0x18, 4), ('stat', p[7], 'w', STATS + 0x18, 4)]
    return steps + [
        ('cursor', CURSOR_SH, 'w', CURSOR, 2),
        ('release descriptor', 0x84006528, 'r', DESC, 4),
        ('release', 0x84006554, 'w', None, 4),
    ]


def _trace(insns, before, s, side, detail, stop, where):
    steps = _steps(s, side)
    n = len(steps) if stop is None else next(i for i, step in enumerate(steps) if step[0] == stop)
    _need(isinstance(detail, list) and len(detail) == n, f'{where}: wrong number of non-stack events')
    hart_word = s.hart << 8
    checked_values = {'request': hart_word | 0x40, 'status': 0x10000 | hart_word,
                      'table': s.held, 'cursor': (s.slot + 1) % N, 'release': hart_word,
                      'total': (_read(before, TOTAL, 4, where) + 1) & 0xFFFFFFFF}
    if s.stats:
        checked_values['stat'] = (_read(before, STATS + 0x18, 4, where) + 1) & 0xFFFFFFFF
    state = {base: bytearray(buf) for base, buf in before.items()}
    ports = {}
    for row, (name, site, rw, target, width) in zip(detail, steps):
        label = f'{where}: {name}'
        _need(isinstance(row, list) and len(row) == 5, f'{label}: malformed event')
        pc, mode, at, size, value = row
        _need(all(type(x) is int for x in (pc, at, size, value)) and (pc, mode, size) == (site, rw, width)
              and at % width == 0 and 0 <= value < 1 << (8 * width), f'{label}: event PC, mode or width')
        _need(site in insns and _memop(insns[site]) == (mode, size), f'{label}: CODE disagrees with access')
        base, off = _locate(state, at, size, label)
        if target is None:
            _need(base == SEM and at not in (REQUEST, *ports.values()), f'{label}: not a distinct semaphore port')
            ports[name] = at
        else:
            _need(at == target, f'{label}: unexpected address')
        if name in checked_values:
            _need(value == checked_values[name], f'{label}: wrong normal-path value')
        if mode == 'r':
            _need(value == int.from_bytes(state[base][off:off + size], 'little'), f'{label}: read disagrees with photo')
        else:
            state[base][off:off + size] = value.to_bytes(size, 'little')
    return state, ports, None if stop is None else steps[n][1]


def _exact_prefix(raw, control, side, stop, before_refs, where):
    _need(before_refs == control['before'], f'{where}: control before hashes differ')
    _need(raw['program'] == control['program'], f'{where}: control caller digest differs')
    cut = control['cuts'][stop]
    n, whole = cut['events'], control[side]
    _need(type(n) is int and 0 <= n < len(whole), f'{where}: not a proper control prefix')
    _need(raw['detail'] == whole[:n], f'{where}: not the exact PC-bearing control prefix')
    event = whole[n]
    _need(cut[side + '_next'] == event and raw['halt'] == event[0], f'{where}: wrong next control event or halt')
    return event


def _boundary(raw, record, side, stop, halt, where):
    marks = [['S', 'public', PUBLIC, LINK], ['S', 'acquire', ACQUIRE, CALL + 4]]
    if stop != 'status':
        marks.append(['S', 'acquired', HOOK, CALL + 4])
    if stop in (None, 'release'):
        marks.append(['S', 'release', RELEASE, LINK])  # tail JAL x0 does not replace the public link
    if stop is None:
        marks.append(['S', 'returned', LINK, LINK])
    source = [['S', BODY, SELECT + 12]] if side == 'child' and stop != 'status' else []
    stages = [[len(raw['detail']), raw['after']]] if stop is None else []
    _need(raw['marks'] == marks == record['marks'], f'{where}: wrong public/acquire/release/caller links')
    _need(raw['source'] == source == record[side + '_source'], f'{where}: wrong compiled-entry link')
    _need(raw['stages'] == stages and record['returns'] == [dict(events=n, regions=r) for n, r in stages],
          f'{where}: wrong real-return stage (or spurious return at a passive stop)')
    _need(raw['halt'] == halt == record['halts'][SIDES.index(side)], f'{where}: wrong stop PC')
    _need(_is_pin(raw['program']) and raw['program'] == record['program'], f'{where}: wrong caller digest')


def _plan():
    singles = {f'h{h}:{c}': (h, bool(i % 2), bool((h + i) % 2), c, None)
               for h in HARTS for i, c in enumerate(CATEGORIES)}
    prefixes = {f'h{h}:{cut}': (h, bool(h), True, 'last', cut) for h in (0, 7) for cut in CUTS}
    return {'return': singles, 'prefix': prefixes}


def check():
    """Return the bounded audit of the hosted local evidence; fail closed on mismatch."""
    here, replay = _path('W27_HERE'), _path('W27_REPLAY')
    pair, pair_pin = _read_json(here / 'PAIR.json')
    manifest, manifest_pin = _read_json(here / 'HISTORIES.json')
    _need(manifest['pair'] == pair_pin and manifest['physical'] is False and _is_pin(manifest['index']),
          'HISTORIES: invalid pair/index binding or physical scope')
    index, index_pin = _read_json(replay / 'index.json', manifest['index'])
    inventory = {kind: len(rows) for kind, rows in index.items()}
    _need(inventory == manifest['cases'] == {'return': 24, 'prefix': 12, 'dual': 12}, 'wrong replay inventory')
    insns = _code(pair)
    receipts, pins = {}, {'PAIR.json': pair_pin, 'HISTORIES.json': manifest_pin, 'index.json': index_pin}
    plans = _plan()
    for kind in plans:
        name = kind.upper() + '.json'
        record, pins[name] = _read_json(here / name)
        _need(record['pair'] == pair_pin and record['kind'] == kind and record['physical'] is False
              and type(record['device_owned_ids']) is int and record['device_owned_ids'] == 0
              and record['modeled_callees'] == [] and record['capacity'] == {'secondary': N, 'regular': R},
              f'{name}: incorrect pair, capacities or scope')
        _need(set(index[kind]) == set(record['cases']) == set(plans[kind]), f'{name}: wrong case keys')
        receipts[kind] = record['cases']
    full, pins['PREFIX_FULL.json'] = _read_json(here / 'PREFIX_FULL.json')
    _need(full['pair'] == pair_pin and full['prefix'] == pins['PREFIX.json']
          and full['physical'] is False and full['resumed'] is False and set(full['controls']) == {'h0', 'h7'},
          'PREFIX_FULL: not the independent controls for these passive runs')

    photos = _Photos(replay)
    cuts, control_inputs, programs, ports_by_hart = {}, {}, {}, {}
    stats_cases = wraps = 0
    for kind, plan in plans.items():
        for key, (hart, placement, stats, category, stop) in plan.items():
            where = f'{kind}/{key}'
            row, record = index[kind][key], receipts[kind][key]
            _need(row['ops'] == 'S' and row['stop'] == stop and set(row['raw']) == set(SIDES),
                  f'{where}: not the specified single public operation')
            scene, before = _setup(photos, row, record, hart, placement, stats, category, where)
            stats_cases += stop is None and stats
            wraps += stop is None and scene.slot == N - 1
            program = record['program']
            _need(programs.setdefault(scene.held, program) == program, f'{where}: caller digest changed for held ID')
            when_cut = {}
            for side in SIDES:
                captured = row['raw'][side]
                label = f'{where}/{side}'
                if stop is not None:
                    control = full['controls'][f'h{hart}']
                    _need(set(control['cuts']) == set(CUTS), f'{label}: incomplete control cut map')
                    event = _exact_prefix(captured, control, side, stop, row['before'], label)
                    when_cut[side] = event
                    control_inputs.setdefault(hart, (scene, before))
                state, ports, halt = _trace(insns[side], before, scene, side, captured['detail'], stop, label)
                _boundary(captured, record, side, stop, halt, label)
                if stop is None:
                    _need(ports_by_hart.setdefault(hart, ports) == ports, f'{label}: same-hart semaphore ports differ')
                _need([event[1:] for event in captured['detail']] == record['events'],
                      f'{label}: ordered non-PC projection differs from public receipt')
                _need(captured['after'] == record['after'], f'{label}: public after hashes differ')
                after = photos.load(captured['after'], scene.small, scene.regular, label)
                _need(state == after, f'{label}: recorded events do not account for every changed byte')
                summary = [_read(after, addr, n, label) for addr, n in
                           ((CURSOR, 2), (TOTAL, 4), (scene.small + 2 * scene.slot, 2), (STATS + 0x18, 4))]
                _need(summary == record['final_secondary'], f'{label}: published secondary fields differ')
            if stop is not None:
                p, c = (when_cut[side] for side in SIDES)
                _need(p[1:] == c[1:], f'{where}: next accesses disagree across images')
                cuts[key] = {'events_before': len(record['events']), 'parent_pc': hex(p[0]),
                             'child_pc': hex(c[0]), 'access': p[1], 'width': p[3]}

    # Controls are independent complete event records, not resumed stops and not
    # additional W27_REPLAY cases. Their terminal hash maps need not have blobs.
    for hart, (scene, before) in control_inputs.items():
        control = full['controls'][f'h{hart}']
        _need([e[1:] for e in control['parent']] == [e[1:] for e in control['child']],
              f'h{hart}: complete control accesses disagree across images')
        for side in SIDES:
            label = f'PREFIX_FULL/h{hart}/{side}'
            state, ports, _ = _trace(insns[side], before, scene, side, control[side], None, label)
            _need(ports == ports_by_hart[hart], f'{label}: control semaphore ports differ from same-hart returns')
            _need({hex(base): _sha(buf) for base, buf in state.items()} == control['after'],
                  f'{label}: recorded control accesses do not account for terminal hashes')

    report = {
        'scope': 'Offline public secondary return of valid CPU-held IDs in isolated, fully allocated queues.',
        'input_sha256': pins, 'code_sha256': dict(PINS), 'index_inventory': inventory,
        'links': {'public_entry': hex(PUBLIC), 'observed_caller_link': hex(LINK),
                  'acquire_jal': {'pc': hex(CALL), 'rd': 1, 'target': hex(ACQUIRE), 'link': hex(HOOK)},
                  'release_jal': {'pc': hex(TAIL), 'rd': 0, 'target': hex(RELEASE), 'preserves_caller_link': True},
                  'native_cursor_sh': hex(CURSOR_SH)},
        'normal': {'cases': len(plans['return']), 'image_captures': 2 * len(plans['return']),
                   'caller_returns': 2 * len(plans['return']), 'harts': list(HARTS),
                   'statistics_present_cases': stats_cases, 'wrapped_cases': wraps,
                   'order': 'Descriptor/read, request/write, matching status/read, secondary updates, '
                            'native cursor SH, descriptor/read, release/write, caller return.'},
        'fixture_semaphore': {'access_width': 4, 'request': hex(REQUEST),
                              'by_hart': {str(h): {name: hex(at) for name, at in ports.items()}
                                          for h, ports in ports_by_hart.items()}},
        'passive': {'cases': len(cuts), 'image_captures': 2 * len(cuts), 'caller_returns': 0,
                    'control_scenes': len(control_inputs), 'resumed': False, 'cuts': cuts,
                    'comparison': 'Exact PC-bearing prefixes under identical before hashes. '
                                  'The next access comes from the completed control, not the stopped capture.'},
        'physical': False, 'device_owned_ids': 0,
        'limits': [
            'The index inventory includes dual histories; only return and prefix were audited.',
            'Nonzero captures model mhartid only. Event and photo checks cover non-stack regions.',
            'Caller link is backed by observed marks and return stages; guest caller bytes are not supplied in the index.',
            'No failed acquisition, hardware, lifecycle, device ownership transition or redirected packet path tested.',
        ],
    }
    _need(len(json.dumps(report, separators=(',', ':')).encode('utf-8')) < 12 * 1024, 'report too large')
    return report
