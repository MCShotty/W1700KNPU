#!/usr/bin/env python3
"""Read two pinned setup receipts and report their measurement boundary (JSON)."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

import primary_owner_pins as pin

BASE = 0x3e900000  # s6:19–24, all of these owner cells are read as u32 LE.
# s4:109–183,334–350. Offset, installed value, classification.
INSTALLS = {
    'primary0': (0x2aa8, 0x3e8a6040, 'primary lane 0 ring-base pointer'),
    'primary1': (0x1f48, 0x3e8a7858, 'primary lane 1 ring-base pointer'),
    'stats0': (0x1f04, 0x3e8610e0, 'lane 0 stats-base pointer'),
    'stats1': (0x1f18, 0x3e8614e0, 'lane 1 stats-base pointer, shared with secondary'),
    'staging0': (0x45a0, 0x3e8a9070, 'secondary staging pointer; not sampled by s3'),
    'staging1': (0x4594, 0x3e8a9670, 'secondary FIFO pointer sampled by s3'),
    'indication_regs': (0x2a9c, 0x2000a040, 'indication register-base pointer'),
    'indication_ring': (0x2aa0, 0x3e836040, 'indication ring-base pointer'),
    'indication_ack': (0x4610, 0x2000a050, 'indication ACK register pointer'),
}
# The trailing three decoded words are discriminators, not inferred ring sizes.
COMMANDS = {
    304: (('primary0', 'stats0', 'staging0'), (0x10, 1, 0x600)),
    305: (('primary1', 'stats1', 'staging1'), (0x12, 1, 0x400)),
    312: (('indication_regs',), (0x18, 0, 0x2000a040)),
    313: (('indication_ring',), (0x18, 1, 0x600)),
    314: (('indication_ack',), (0x13, 0x13, 0x2000a050)),
}
# s2:144–160,181–215,231–235,298–301; only actual callers 0 and 1 (s1:5).
INDEX = (0x3e902cec, 0x3e902aac)
PRIMARY_OFFSETS = (0x14, 0x24, 0x28, 0x2c, 0x30, 0x6c)
CONSTRUCTOR_END = 301


class EvidenceError(ValueError):
    pass


def _need(ok, reason):
    if not ok:
        raise EvidenceError(reason)


def _pinned_json(raw, expected, label):
    actual = sha256(raw).hexdigest()
    _need(actual == expected, f'{label} SHA-256 mismatch: expected {expected}, got {actual}')
    return json.loads(raw), actual


def load_receipts(owner_path, stage_path):
    """Read exact bytes of s4 then s3; return documents and actual SHA-256s."""
    owner, owner_sha = _pinned_json(Path(owner_path).read_bytes(), pin.OWNER_SHA256, 's4 OWNER.json')
    stage, stage_sha = _pinned_json(Path(stage_path).read_bytes(), pin.STAGE_SHA256, 's3 OWNER_STAGE.json')
    return owner, stage, {'s4': owner_sha, 's3': stage_sha}


def _address(n):
    return f'0x{n:08x}'


def _request(row, serial, tail):
    raw = bytes.fromhex(row['request'])
    _need(len(raw) >= 0x38 and raw[8:12] == b'NCS2', f'owner request scope at #{serial}')
    offsets = (0, 4, 0x0c, 0x10, 0x14, 0x18, 0x2c, 0x30, 0x34)
    words = tuple(int.from_bytes(raw[i:i+4], 'little') for i in offsets)
    _need(words == (0x3f, 1, 2, 0x50, 1, serial - 6, *tail) and row['flags'] == 7,
          f'owner request/reply discriminators at #{serial}')
    return {'tag_at_0x08': 'NCS2', 'length_bytes': len(raw),
            'u32le_by_offset': {hex(i): hex(w) for i, w in zip(offsets, words)}}


def _owner_setup(owner):
    offsets = owner['wire_table_offsets']
    for field, (off, _, _) in INSTALLS.items():
        _need(offsets.get(field) == off, f'owner register mapping: {field}')
    state = owner['after_reset'].copy()
    _need(state == dict.fromkeys(offsets, 0), 'owner reset snapshot')
    through_constructor = None
    previous = (0, 1)
    effects = {}
    for row in owner['changes']:
        where = row['where']
        _need(where in ('between', 'wire'), 'owner change phase')
        on_wire = where == 'wire'
        event_field = 'serial' if on_wire else 'before_serial'
        serial = row.get(event_field)
        _need(type(serial) is int and 1 <= serial <= pin.REPLIES and
              (serial, int(on_wire)) > previous, 'owner change phase/order')
        previous = (serial, int(on_wire))
        if through_constructor is None and serial > CONSTRUCTOR_END:
            through_constructor = state.copy()
        changed = row['changed']
        if set(changed) & INSTALLS.keys() or (on_wire and serial in COMMANDS):
            _need(on_wire and serial in COMMANDS, f'owner setup phase at #{serial}')
            fields, tail = COMMANDS[serial]
            _need(set(changed) == set(fields), f'owner setup fields at #{serial}')
            request = _request(row, serial, tail)
            registers = {}
            for field in fields:
                off, value, role = INSTALLS[field]
                _need(changed[field] == [0, value], f'owner installed value: {field}')
                registers[field] = dict(cell=_address(BASE + off), width_bytes=4, role=role,
                                        before=0, after=_address(changed[field][1]))
            effects[serial] = dict(reply=serial, phase='wire', flags=row['flags'],
                                   request=request, firmware_cells=registers)
        for field, (old, new) in changed.items():
            _need(field in state and state[field] == old and old != new,
                  f'owner discontinuous change: {field} at #{serial}')
            state[field] = new
    _need(set(effects) == set(COMMANDS), 'missing numbered owner setup effect')
    _need(through_constructor == owner['after_301'] and
          all(through_constructor[k] == 0 for k in INSTALLS), 'owner #301 constructor boundary')
    _need(state == owner['after_339'], 'owner #339 setup boundary')
    _need(state['host_rx0_cache'] == state['host_rx1_cache'] == 0, 'unexpected host RX cache')
    return list(effects.values())


def _sample(actual, reference, where):
    counters = actual['counters']
    expected = reference['counters']
    _need((counters is None if expected is None else
           isinstance(counters, dict) and set(counters) == set(expected)),
          f'stage stats observation scope at {where}')
    # JSON comparison avoids treating false, 0, and 0.0 as interchangeable.
    _need(json.dumps(actual, sort_keys=True) == json.dumps(reference, sort_keys=True),
          f'stage sample at {where}')


def _stage_observations(stage, owner):
    expected = pin.stage_specimen()
    _need(stage['layout'] == expected['layout'], 'stage observation scope/layout')
    _need(set(stage['points']) == set(expected['points']), 'stage point phase/number')
    for serial, reference in expected['points'].items():
        point = stage['points'][serial]
        _need(set(point) == {'before', 'after'}, f'stage point phases at #{serial}')
        for side in ('before', 'after'):
            _sample(point[side], reference[side], f'{side} #{serial}')
    _need(len(stage['changes']) == len(expected['changes']), 'stage change phase/count')
    snapshots = [stage['points']['1']['before']]
    transitions = []
    for actual, reference in zip(stage['changes'], expected['changes']):
        stamp = {k: v for k, v in actual.items() if k != 'observed'}
        _need(stamp == {k: v for k, v in reference.items() if k != 'observed'},
              'stage change phase/number')
        sample = actual['observed']
        _sample(sample, reference['observed'], stamp)
        cells = sample['cells']
        before = snapshots[-1]['cells']
        transitions.append(dict(stamp, cell_changes={k: [before[k], v] for k, v in cells.items()
                                                     if before[k] != v}))
        snapshots.append(sample)
    _sample(stage['terminal'], expected['terminal'], 'terminal')
    _need(stage['terminal'] == stage['points']['339']['after'], 'stage terminal vs #339')
    # The second transition is the validated #305 after-reply snapshot. s4's
    # wire delta and terminal for these cells agree by _owner_setup's fold.
    for stage_name, owner_name in (('fifo', 'staging1'), ('stats', 'stats1')):
        off = owner['wire_table_offsets'][owner_name]
        _need(stage['layout'][stage_name] == [BASE + off, 4] and
              snapshots[2]['cells'][stage_name] == owner['after_339'][owner_name],
              f'cross-receipt ownership of {stage_name}')
    return snapshots, transitions


def _span(start, length):
    return start, start + length


def _hex_span(span):
    return [_address(i) for i in span]


def _overlap(a, b):
    return max(a[0], b[0]) < min(a[1], b[1])


def _coverage(owner, stage, snapshots):
    cell_reads = [_span(a, w) for a, w in stage['layout'].values()]
    fifo_reads, stats_reads = set(), set()
    for sample in snapshots:  # s5:24–33,39–52; changes include all differing samples.
        if sample['fifo'] is not None:
            fifo_reads.add(_span(sample['cells']['fifo'], pin.SLOT_BYTES * pin.FIFO_SLOTS))
        if sample['counters'] is not None:
            base = sample['cells']['stats']
            stats_reads.update(_span(base + int(k, 16), 4) for k in sample['counters'])
    stage_reads = set(cell_reads) | fifo_reads | stats_reads

    def sampled(span):
        return any(_overlap(span, read) for read in stage_reads)

    shared = sorted(k for k, (off, _, _) in INSTALLS.items() if sampled(_span(BASE + off, 4)))
    _need(shared == ['staging1', 'stats1'], 'unexpected overlap of owner and stage cells')
    lanes = []
    for lane, index in enumerate(INDEX):
        ring = owner['after_339'][f'primary{lane}']
        stats = owner['after_339'][f'stats{lane}']
        ring_span, index_span = _span(ring, 512 * 12), _span(index, 2)
        stats_spans = {hex(i): _span(stats + i, 4) for i in PRIMARY_OFFSETS}
        _need(not any(sampled(x) for x in (ring_span, index_span, *stats_spans.values())),
              f'stage unexpectedly measures lane {lane} runtime storage')
        lanes.append(dict(lane=lane, ring=_hex_span(ring_span), index=_hex_span(index_span),
                          stats_by_offset={k: _hex_span(v) for k, v in stats_spans.items()},
                          intersects_stage_read_set=False))
    return dict(range_convention='[start,end), byte addresses; primary geometry from s2, not measured',
                shared_setup_cells=shared, fifo_reads=[_hex_span(x) for x in sorted(fifo_reads)],
                stats_reads=[_hex_span(x) for x in sorted(stats_reads)], primary_runtime=lanes)


def _from_receipts(owner, stage, owner_sha):
    """Semantic layer; does not authenticate the raw files. Test mutations here."""
    _need(owner['hardware'] is False and stage['hardware'] is False and
          stage['experimental'] is False, 'scope: selected nonexperimental, nonphysical setup only')
    _need(owner['matched_replies'] == stage['matched_replies'] == pin.REPLIES,
          'scope: not all 339 selected setup replies')
    _need(stage['owner_sha256'] == owner_sha == pin.OWNER_SHA256, 'owner file link (SHA-256)')
    _need(owner['pin']['lock'] == stage['source_lock'] == pin.SOURCE_LOCK, 'owner source lock')
    _need(owner['wire339'] == stage['wire_sha256'] == pin.WIRE_SHA256, 'owner wire transcript pin')
    for name, value in (('parked', [1] * 8), ('drain', [0] * 13), ('admission', 0)):
        _need(owner[name] == stage[name] == value, f'scope: terminal {name}')
    setup = _owner_setup(owner)
    snapshots, transitions = _stage_observations(stage, owner)
    coverage = _coverage(owner, stage, snapshots)
    terminal = stage['terminal']
    handoff = owner['handoff']['rro-ind']
    regs = owner['after_339']['indication_regs']
    _need(regs == 0x20000000 + handoff['radio_offset'] and
          owner['after_339']['indication_ack'] == regs + 0x10, 'indication register/ACK owner mapping')
    return dict(
        scope='Selected Linux/NPU setup semantics only; no hardware, packet delivery or worker qualification',
        owner=dict(matched_replies=owner['matched_replies'], source_lock=stage['source_lock'],
                   wire_sha256=stage['wire_sha256'], parked=stage['parked'], drain=stage['drain'],
                   admission=stage['admission'],
                   provenance='Receipts attest matched real callback returns in the selected replay; '
                              'no raw transcript or execution is verified by this report (s5:36–59; s6:31–70).'),
        boundary=dict(constructor_replies=[1, CONSTRUCTOR_END], setup_continuation=[302, pin.REPLIES],
                      through_301='All six primary/stats/secondary pointer cells still zero',
                      at_339='Final selected setup boundary, not READY or admission'),
        setup_effects=setup,
        indication_handoff=dict(name='rro-ind', radio_offset=hex(handoff['radio_offset']),
                                native_bus=_address(handoff['native_bus']),
                                radio_readback=_address(handoff['radio_readback']),
                                retained_host_dma=_address(handoff['retained_host_dma'])),
        stage=dict(changes=transitions, point_replies=sorted(map(int, stage['points'])),
                   unchanged_point_replies=sorted(int(n) for n, p in stage['points'].items()
                                                  if p['before'] == p['after']),
                   layout={k: dict(cell=_address(a), width_bytes=w)
                           for k, (a, w) in stage['layout'].items()},
                   terminal_cells=terminal['cells'], fifo=terminal['fifo'],
                   fifo_format=dict(slots=128, stride_bytes=12, ownership_byte=8, ownership_bit=0),
                   sampled_secondary_stats=terminal['counters'],
                   gates='s7 entry needs start != 0, mode == 3, service != 0; the two primary calls '
                         'and secondary scan also need feature == 1. At #338 only mode/service '
                         'change; start/feature remain zero in the observations, not an instruction trace.'),
        coverage=coverage,
        primary_not_measured=[
            'Dispatch at 0x8400e500 (lane 0) / 0x8400e510 (lane 1) into 0x8400a3f6, '
            'or a proposed RV32 ILP32 replacement/ABI: s5 has no PC/call trace (s1:3–7; s7:288–309).',
            'Normal unowned-slot return, or primary slot mutation/clear: 12-byte primary slots use '
            'byte +0xa bit 0, not the secondary byte +8 bit 0 (s2:162–215; s7:300–309).',
            '16-bit primary index progression, wrap at 512, and lane 0 up-to-256 vs lane 1 '
            'up-to-one slot per call: neither index nor ring is sampled (s2:142–160,181–215,298–301).',
            'Primary 32-bit counters, including owned slot, signed negative ID, zero length, '
            'zero/nonzero scheduler result and retired slot: even shared stats1 is read only at '
            'disjoint secondary offsets (s2:168–201,257–297; s5:21–32).',
            'Nine-word scheduler ABI/values to 0x8400f8be, including the stack word and '
            'instruction-selected widths; returned zero, returned nonzero, or unreturned '
            'call; later 0x84004d0e free and cleanup/order: no such trace in s5 '
            '(s1:5; s2:169–192,236–288).',
        ],
    )


def build_report(owner_path, stage_path):
    """Validate both file pins before reporting; never replay or write a receipt."""
    owner, stage, digests = load_receipts(owner_path, stage_path)
    report = _from_receipts(owner, stage, digests['s4'])
    report['inputs'] = {s: dict(path=str(path), sha256=digests[s])
                        for s, path in (('s4', owner_path), ('s3', stage_path))}
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('owner_json', help='s4: the selected OWNER.json')
    parser.add_argument('stage_json', help='s3: the corresponding OWNER_STAGE.json')
    args = parser.parse_args(argv)
    try:
        report = build_report(args.owner_json, args.stage_json)
    except (EvidenceError, OSError, json.JSONDecodeError) as exc:
        parser.exit(2, f'evidence report refused: {exc}\n')
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
