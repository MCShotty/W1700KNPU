"""Offline audit of the W27 public single-return captures (standard library only).

The oracle predicts accesses from decoded inputs. Its predictions are not the
observations: those come from the index's PC-bearing detail and hashed photos.
No checkpoint generator, guest runner, or CODE execution is used.
"""

from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import struct


N, REG_N = 0x4000, 0x7000
RAM, SEM, GP = 0x3e900000, 0x1ec03000, 0x3e9013a8
CURSOR, TABLE, TOTAL = GP + 0x7d8, GP + 0x7e0, GP + 0x7e4
CONSUMER, DESCRIPTOR, REG_CURSOR = 0x3e901ba4, GP + 0x800, GP + 0x7ec
STATS_PTR, STATS = 0x3e901f08, 0x3e904000
SECONDARY_STAT, REG_STAT = STATS + 0x18, STATS + 0x4c
PUBLIC, HOOK, JOIN, CURSOR_SH = 0x84004d0e, 0x84004d22, 0x84004d5a, 0x84004d6e
ACQUIRE, RELEASE, HELPER_END = 0x840064b4, 0x8400651c, 0x8400655c
SELECT, BODY, CALLER_LINK = 0x84059800, 0x8405981c, 0x46510010
SIDES = ('parent', 'child')
CODE_PINS = {
    'parent': '633ffee99d979972924b0df35c8d41af48395c3f19cc79b1301bbed55740d91a',
    'child': '6114c8d663a9a7269f5bbbb4b0b4ab2b8bba568954669105448c647bf3041f71',
}
MARKS = [
    ['S', 'public', PUBLIC, CALLER_LINK], ['S', 'acquire', ACQUIRE, HOOK],
    ['S', 'acquired', HOOK, HOOK], ['S', 'release', RELEASE, CALLER_LINK],
    ['S', 'returned', CALLER_LINK, CALLER_LINK],
]
HARTS = (0, 1, 2, 3, 4, 7)
CASE_KEYS = {f'h{h}:{k}' for h in HARTS for k in ('empty', 'middle', 'last', 'last-room')}
TABLE_WORDS = struct.Struct(f'<{N}H')
SHA = re.compile(r'[a-f0-9]{64}')


class VerificationError(ValueError):
    pass


def _need(condition, context, message):
    if not condition:
        raise VerificationError(f'{context}: {message}')


def _digest(data):
    return sha256(data).hexdigest()


def _is_pin(value):
    return isinstance(value, str) and SHA.fullmatch(value) is not None


class _Photos:
    def __init__(self, replay):
        self.blobs = replay / 'blobs'
        self.cache = {}

    def read(self, refs, context):
        regions = {}
        for key, pin in refs.items():
            base = int(key, 16)
            _need(hex(base) == key and 0 <= base <= 0xffffffff and _is_pin(pin),
                  context, 'noncanonical region reference')
            if pin not in self.cache:
                data = (self.blobs / pin).read_bytes()
                _need(_digest(data) == pin, context, f'blob hash mismatch at {key}')
                self.cache[pin] = data
            regions[base] = self.cache[pin]
        return regions


@dataclass
class _Evidence:
    public: dict
    rows: dict
    photos: _Photos
    pins: dict
    body_end: int


def _load():
    here, replay = Path(os.environ['W27_HERE']), Path(os.environ['W27_REPLAY'])
    pair_bytes = (here / 'PAIR.json').read_bytes()
    public_bytes = (here / 'RETURN.json').read_bytes()
    manifest = json.loads((here / 'HISTORIES.json').read_bytes())
    pair, public = json.loads(pair_bytes), json.loads(public_bytes)
    pair_pin = _digest(pair_bytes)
    _need(pair_pin == manifest['pair'] == public['pair'], 'receipts', 'PAIR digest mismatch')
    build = pair['build']
    _need((build['parent_code'], build['code']) == (CODE_PINS['parent'], CODE_PINS['child']),
          'PAIR', 'unexpected image identities')
    body = build['sections']['.put_text']
    _need(body['pc'] == BODY and body['bytes'] == 56, 'PAIR', 'unexpected C body extent')
    _need(manifest['physical'] is public['physical'] is False and public['kind'] == 'return'
          and public['device_owned_ids'] == 0 and public['modeled_callees'] == []
          and public['capacity'] == {'secondary': N, 'regular': REG_N},
          'receipts', 'unexpected fixture scope')

    index_bytes = (replay / 'index.json').read_bytes()
    index_pin = _digest(index_bytes)
    _need(index_pin == manifest['index'], 'replay', 'index digest mismatch')
    index = json.loads(index_bytes)
    _need(set(index) == {'return', 'prefix', 'dual'}
          and {k: len(rows) for k, rows in index.items()} == manifest['cases'],
          'replay', 'index inventory differs from HISTORIES')
    rows, cases = index['return'], public['cases']
    _need(set(rows) == set(cases) == CASE_KEYS, 'returns', 'not the complete public single-return set')
    return _Evidence(cases, rows, _Photos(replay), {
        'pair': pair_pin, 'index': index_pin, 'return': _digest(public_bytes),
    }, BODY + body['bytes'])


def _locate(regions, addr, size):
    for base, buf in regions.items():
        offset = addr - base
        if 0 <= offset and offset + size <= len(buf):
            return base, offset
    raise VerificationError(f'field outside photographed regions: {addr:#x}/{size}')


def _read(regions, addr, size):
    base, off = _locate(regions, addr, size)
    return int.from_bytes(regions[base][off:off + size], 'little')


@dataclass(frozen=True)
class _Input:
    hart: int
    small: int
    regular: int
    consumer: int
    slot: int
    occupied: int
    held: int
    old_word: int
    total: int
    stats: int
    stat_word: int
    desc: int
    request: int
    status: int
    release: int
    status_word: int
    regular_slot: int


def _decode(before, case, public, name):
    small, regular = _read(before, TABLE, 4), case['regular']
    smap, rmap = small - 256, regular - 256
    _need(small == case['small'] and len({RAM, SEM, smap, rmap}) == 4
          and set(before) == {RAM, SEM, smap, rmap}
          and len(before[smap]) == 0x9000 and len(before[rmap]) == 0xf000,
          name, 'not the two complete guarded table mappings')
    spans = sorted((b, b + len(buf)) for b, buf in before.items())
    _need(all(start < end for start, end in spans)
          and all(left[1] <= right[0] for left, right in zip(spans, spans[1:])),
          name, 'empty or overlapping photos')

    slot, consumer = _read(before, CURSOR, 2), _read(before, CONSUMER, 2)
    _need(slot < N and consumer < N, name, 'invalid secondary cursor')
    occupied = (slot - consumer) % N
    table = TABLE_WORDS.unpack_from(before[smap], 256)
    old_word = table[slot]
    # The documented seed puts (argument+1)%N at the producer. Decode that
    # fixture marker and corroborate the indexed argument, not a register dump.
    held = (old_word - 1) % N
    _need(old_word < N and 0 < occupied < N
          and (slot, occupied, held) == (case['slot'], case['occupied'], case['held'])
          == (public['old_slot'], public['resident'], public['held_id']),
          name, 'before bytes disagree with single-return fixture inputs')
    resident = {table[(consumer + i) % N] for i in range(occupied)}
    _need(len(resident) == occupied and max(resident) < N and held not in resident,
          name, 'invalid resident arc (including the held-back entry)')

    stats = _read(before, STATS_PTR, 4)
    _need(stats in (0, STATS) and public['statistics'] is bool(stats)
          and public['placement'] is (small > regular), name, 'unexpected stats pointer or placement')
    regular_slot = _read(before, REG_CURSOR, 2)
    _need(regular_slot < REG_N and regular_slot == case['regular_slot'],
          name, 'regular producer differs from indexed placement')
    desc = _read(before, DESCRIPTOR, 4)
    _need(desc == 0x1d, name, 'unexpected secondary descriptor')

    # Use the public receipt to pin the three semaphore *addresses*. The
    # before status word, request/release values and event order are checked
    # separately. This is not an independent derivation of hardware routing.
    request, status, release = (public['events'][i][1] for i in (1, 2, -1))
    _need(len({request, status, release}) == 3
          and all(p % 4 == 0 and SEM <= p <= SEM + len(before[SEM]) - 4
                  for p in (request, status, release)), name, 'invalid fixture semaphore locations')
    status_word = _read(before, status, 4)
    hart = (status_word >> 8) & 0xff
    _need(status_word == (0x10000 | (hart << 8)) and hart == public['hart']
          and name.startswith(f'h{hart}:'), name, 'before status is not a matching acquisition')
    return _Input(hart, small, regular, consumer, slot, occupied, held, old_word,
                  _read(before, TOTAL, 4), stats, _read(before, SECONDARY_STAT, 4),
                  desc, request, status, release, status_word, regular_slot)


def _access_oracle(s):
    """Expected ordered functional accesses for the ordinary matching return."""
    tag = s.hart << 8
    events = [
        ['r', DESCRIPTOR, 4, s.desc], ['w', s.request, 4, tag | 0x40],
        ['r', s.status, 4, s.status_word], ['r', TABLE, 4, s.small],
        ['r', CURSOR, 2, s.slot], ['r', TOTAL, 4, s.total], ['r', STATS_PTR, 4, s.stats],
        ['w', s.small + 2 * s.slot, 2, s.held], ['w', TOTAL, 4, (s.total + 1) & 0xffffffff],
    ]
    if s.stats:
        events.extend([['r', s.stats + 0x18, 4, s.stat_word],
                       ['w', s.stats + 0x18, 4, (s.stat_word + 1) & 0xffffffff]])
    events.extend([['w', CURSOR, 2, (s.slot + 1) % N],
                   ['r', DESCRIPTOR, 4, s.desc], ['w', s.release, 4, tag]])
    return events


def _predicted_photo(before, expected):
    regions = {b: bytearray(buf) for b, buf in before.items()}
    for op, addr, width, value in expected:
        if op == 'w':
            base, off = _locate(regions, addr, width)
            regions[base][off:off + width] = value.to_bytes(width, 'little')
    return regions


def _compare_detail(detail, expected, side, body_end, context):
    _need(len(detail) == len(expected), context, 'ordered functional access count differs')
    for i, (entry, want) in enumerate(zip(detail, expected)):
        _need(isinstance(entry, list) and len(entry) == 5
              and all(type(entry[j]) is int for j in (0, 2, 3, 4))
              and entry[1:] == want, context, f'ordered functional access {i} differs')
        pc = entry[0]
        if want[:3] == ['w', CURSOR, 2]:
            _need(pc == CURSOR_SH, context, 'cursor store is not at native SH')
            continue
        if i < 3:
            start, end = ACQUIRE, RELEASE
        elif i >= len(expected) - 2:
            start, end = RELEASE, HELPER_END
        else:
            start, end = (HOOK + 4, JOIN) if side == 'parent' else (BODY, body_end)
        _need(pc % 2 == 0 and start <= pc < end, context, f'unexpected access PC at event {i}')


def _compare_regions(observed, expected, context):
    _need(observed.keys() == expected.keys(), context, 'region set differs')
    for base in expected:
        _need(observed[base] == expected[base], context, f'bytes differ at region {base:#x}')


def _regular_fields(regions, s):
    return [_read(regions, REG_CURSOR, 2), _read(regions, s.regular + 2 * s.regular_slot, 2),
            _read(regions, REG_STAT, 4)]


def _check_case(evidence, name, case):
    public = evidence.public[name]
    _need(case['ops'] == 'S' and case['stop'] is None and set(case['raw']) == set(SIDES),
          name, 'not a complete single on both images')
    _need(case['before'] == public['before'], name, 'before receipt differs')
    before = evidence.photos.read(case['before'], name + ' before')
    s = _decode(before, case, public, name)
    expected = _access_oracle(s)
    final = _predicted_photo(before, expected)
    n = len(expected)
    program = public['program']
    _need(_is_pin(program) and public['marks'] == MARKS and public['halts'] == [None, None]
          and public['returns'] == [{'events': n, 'regions': public['after']}],
          name, 'public full-return receipt differs')
    _need(public['events'] == expected, name, 'public functional receipt differs from oracle')
    regular = _regular_fields(before, s)
    # Regular count has no decoded address in the scoped interface. Its bytes
    # are covered by the exact RAM comparison, not by a guessed field offset.
    _need(len(public['final_regular']) == 4
          and regular == [public['final_regular'][i] for i in (0, 2, 3)],
          name, 'decoded regular fields differ from public receipt')
    for side in SIDES:
        raw = case['raw'][side]
        ctx = f'{name} {side}'
        source = [] if side == 'parent' else [['S', BODY, SELECT + 12]]
        _need(raw['program'] == program and raw['marks'] == MARKS and raw['halt'] is None
              and raw['source'] == public[side + '_source'] == source,
              ctx, 'caller, marks, or compiled-entry evidence differs')
        _compare_detail(raw['detail'], expected, side, evidence.body_end, ctx)
        _need(raw['after'] == public['after'] and raw['stages'] == [[n, public['after']]],
              ctx, 'final or actual return-stage receipt differs')
        after = evidence.photos.read(raw['after'], ctx + ' final')
        at_return = evidence.photos.read(raw['stages'][0][1], ctx + ' return stage')
        _compare_regions(after, final, ctx + ' final')
        _compare_regions(at_return, final, ctx + ' return stage')
        secondary = [_read(after, CURSOR, 2), _read(after, TOTAL, 4),
                     _read(after, s.small + 2 * s.slot, 2), _read(after, SECONDARY_STAT, 4)]
        _need(secondary == public['final_secondary'] and _regular_fields(after, s) == regular,
              ctx, 'decoded final fields differ')
    return {'input': [s.hart, s.small, s.regular, s.consumer, s.slot, s.occupied, s.held,
                      s.old_word, s.total, s.stats, s.stat_word],
            'secondary_after': secondary, 'regular_before_and_after': regular, 'events_each': n}


def check():
    """Read the qualification inputs and return a compact report; fail on a mismatch."""
    evidence = _load()
    rows = {name: _check_case(evidence, name, case) for name, case in sorted(evidence.rows.items())}
    return {
        'scope': 'Recorded complete CPU-only public secondary singles; no prefix, dual or redirected path checks',
        'physical': False, 'device_owned_ids': 0,
        'csr_scope': 'Only the recorded fixture hart identity; nonzero mhartid inputs were modeled',
        'receipts_sha256': evidence.pins, 'code_pins_from_pair': dict(CODE_PINS),
        'cases_checked': len(rows), 'image_histories_checked': len(SIDES) * len(rows),
        'ordered_comparison': ('All nonstack detail in order, projecting out PC for functional equality; '
                               'PC ranges, native cursor PC/width, marks and source checked separately'),
        'photo_comparison': ('All four mapped regions byte-for-byte at final and at caller return, '
                             'including both complete tables, guards and untouched RAM bytes'),
        'input_provenance': ('Held argument decoded from the seed marker and checked against metadata, not a '
                             'register dump. Regular table start comes from the index; semaphore locations '
                             'come from RETURN.json. Caller digest and image identities are receipt metadata.'),
        'before_input_columns': ['hart_from_status', 'secondary_table', 'regular_table', 'consumer', 'producer',
                                 'resident_count', 'held_argument', 'old_target_word', 'total', 'stats_pointer',
                                 'secondary_stat_word_even_if_disabled'],
        'secondary_after_columns': ['producer', 'total', 'target_word', 'secondary_stat_word_even_if_disabled'],
        'regular_before_and_after_columns': ['producer', 'word_at_old_producer', 'regular_stat_word'],
        'regular_count_scope': 'Covered by unchanged RAM, not independently decoded',
        'cases': rows,
    }
