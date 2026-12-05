"""Optional offline observations from the canonical W25/W26 public reset runner.

Importing this adapter needs only the standard library and w26_reset. Actual
inputs are read only on explicit opt-in; no guest/runner hooks are added here.
"""

from hashlib import sha256
from importlib import import_module
import json
import os
from pathlib import Path
from struct import Struct
import sys

import w26_reset as w


N, R = w.TABLE_COUNT, w.REGULAR_COUNT
_H = Struct('<H')
_HEAD, _SMALL_BYTES, _REGULAR_BYTES = 0x100, 0x9000, 0xf000
_CASES = (
    ('table-first', w.Phase.BEFORE_FILL_STORE, 0, 0),
    ('table-middle', w.Phase.BEFORE_FILL_STORE, N // 2, 0),
    ('table-last', w.Phase.BEFORE_FILL_STORE, N - 1, 0),
    ('clear-consumer', w.Phase.BEFORE_GLOBAL_CLEAR, N, 0),
    ('clear-producer', w.Phase.BEFORE_GP_CLEAR, N, 1),
    (None, w.Phase.CALLER, N, 2),
)


def _need(ok, message):
    if not ok:
        raise w.Mismatch(message)


def _read_record(path):
    raw = path.read_bytes()
    return json.loads(raw), sha256(raw).hexdigest()


def _views(pair):
    # views() knows the published CODE *and* DATA pins. It also accepts the
    # canonical --export layout, if that is where the host supplied the pair.
    paths = {side: Path(value) for side in ('parent', 'child')
             if (value := os.environ.get(f'W26_{side.upper()}_CODE'))}
    if paths.keys() == {'parent', 'child'}:
        cache = paths['parent'].parent.parent
        if (all(path == cache / side / 'CODE' for side, path in paths.items())
                and (cache / 'selected' / 'CODE').is_file()):
            return pair.views(cache)
    return pair.views()


def _linked_store(code, base, symbol):
    # Decode only the bounded, pinned RV32IMAC index-fill function. Establish
    # the SH site before looking at any recorded halt PC.
    pc, size = symbol['pc'], symbol['bytes']
    end = pc + size
    _need(w.ADAPTER_LO <= pc < end <= w.ADAPTER_HI and pc % 2 == size % 2 == 0
          and 0 <= pc - base < end - base <= len(code), 'bad linked fill span')
    stores = []
    while pc < end:
        low = int.from_bytes(code[pc - base:pc - base + 2], 'little')
        if low & 3 != 3:
            pc += 2
        else:
            _need(low & 0x1f != 0x1f and pc + 4 <= end, 'bad linked instruction size')
            if low & 0x707f == 0x1023:
                stores.append(pc)
            pc += 4
    _need(len(stores) == 1, 'expected a single SH site in the pinned index fill')
    return stores[0]


def _regions(runner, layout, memory):
    small = memory[layout.table - _HEAD]
    regular = memory[layout.regular - _HEAD]
    ram = memory[runner.RAM]
    _need((len(small), len(regular), len(ram)) == (_SMALL_BYTES, _REGULAR_BYTES, 0x5000),
          'incomplete mapped snapshot')
    return small, regular, ram


def _image(runner, layout, regions):
    small, regular, ram = regions
    g, gp = w.GLOBAL_CURSOR - runner.RAM, layout.gp_cursor - runner.RAM
    start = _HEAD - w.GUARD
    return w.Image(small[start:_HEAD + 2*N + w.GUARD],
                   regular[start:_HEAD + 2*R + w.GUARD], ram[g:g+4], ram[gp:gp+12])


def _cursors(image):
    return [_H.unpack_from(cell)[0] for cell in (image.global_cell, image.gp_cells)]


def _initial(runner, scene, ownership, before):
    layout = w.Layout(gp=runner.GP, table=scene.small, regular=scene.regular,
                      caller_link=runner.CALLER + 8)
    regions = _regions(runner, layout, before)
    small, regular, _ = regions
    end = _HEAD + 2*N
    _need(small[:_HEAD] == b'\xa5' * _HEAD and small[end:] == b'\xa5' * (_SMALL_BYTES - end),
          'wrong original secondary guards')
    for i, (old,) in enumerate(_H.iter_unpack(memoryview(small)[_HEAD:end])):
        wanted = (13*i + 37) % N
        if old != wanted:
            raise w.Mismatch(f'original secondary slot {i}: {old} != {wanted}')
    seeded_regular = bytearray(b'\x5a' * _REGULAR_BYTES)
    for i in range(4):
        _H.pack_into(seeded_regular, _HEAD + 2*(scene.old_regular - 4 + i), i)
    _need(regular == seeded_regular, 'wrong original regular region or guards')
    image = _image(runner, layout, regions)
    _need(_cursors(image) == [71, 94], 'wrong original secondary cursor seeds')
    return w.Fixture(layout, ownership, image), regions


def _after_image(runner, fixture, original, capture, clears):
    layout = fixture.layout
    regions = _regions(runner, layout, capture)
    small, regular, ram = regions
    end = _HEAD + 2*N
    _need(small[:_HEAD] == original[0][:_HEAD] and small[end:] == original[0][end:],
          'secondary guard changed outside or inside the oracle view')
    _need(regular == original[1], 'regular table or its guards changed')
    want_ram = bytearray(original[2])
    for addr in (w.GLOBAL_CURSOR, layout.gp_cursor)[:clears]:
        off = addr - runner.RAM
        want_ram[off:off+2] = b'\0\0'
    _need(ram == want_ram, 'RAM changed outside the two eligible cursor halfwords')
    return _image(runner, layout, regions)


def _boundary(record, link, full):
    marks = [
        ['reset', w.ENTRY, link],
        ['acquire-A', w.ACQUIRE, 0x84004e2c], ['acquired-A', 0x84004e2c, 0x84004e2c],
        ['acquire-B', w.ACQUIRE, 0x84004e38], ['acquired-B', 0x84004e38, 0x84004e38],
    ]
    if full:
        marks += [['release-A', w.RELEASE, 0x84004e66], ['release-B', w.RELEASE, link],
                  ['reset-return', link, 0]]
    _need(record['marks'] == marks, 'wrong public/lock boundary marks or links')
    if full:
        _need(record['halt'] is None and type(record['ret']) is int and record['ret'] == 0
              and record['stages'] == [record['after']], 'no complete same-caller reset boundary')
        return record['marks'][-1][1], True
    _need(record['halt'] is not None and record['ret'] is None and not record['stages'],
          'a pending instruction was credited as a return')
    return record['halt'], False


def _body_events(events, marks, sem_base, sem_bytes):
    """Project both observation channels, without generating expected events.

    Anchor each recorded helper transfer at its observed descriptor read in
    the access stream. compare() checks the actual argument and full helper
    traffic; this projection only checks the I/O envelope before eliding it.
    Any other captured access is forwarded, including same-value extra stores.
    """
    transfers = iter(m for m in marks if m[0].startswith(('acquire-', 'release-')))
    stream = iter(events)
    for row in stream:
        op, addr, width, _ = row
        if op != 'r' or addr not in (w.A, w.B) or width != 4:
            yield row
            continue
        mark = next(transfers, None)
        _need(mark is not None, 'descriptor read without recorded helper transfer')
        name, pc, link = mark
        for kind in ('wr' if name.startswith('acquire-') else 'w'):
            access = next(stream, None)
            _need(access is not None and access[0] == kind and access[2] == 4
                  and sem_base <= access[1] <= sem_base + sem_bytes - 4,
                  'wrong helper access envelope')
        yield ('call', pc, addr, link)
    _need(next(transfers, None) is None, 'recorded helper transfer without descriptor read')


def _case(runner, images, syms, scene, ownership, case, linked_sh):
    stop, phase, stores, clears = case
    cut = w.Cut(phase, stores if phase is w.Phase.BEFORE_FILL_STORE else None)
    full = stop is None
    a, b, before = runner.compare(images, scene, syms, stop=stop, chain=False)
    fixture, original = _initial(runner, scene, ownership, before)
    summaries = []
    for child, record in ((False, a), (True, b)):
        pc, returned = _boundary(record, fixture.layout.caller_link, full)
        after = _after_image(runner, fixture, original, record['after'], clears)
        source = [(row['loop'], row['entry'], row['count']) for row in record['source']]
        _need(source == ([('reset', syms['w26_index_fill']['pc'], N)] if child else []),
              'wrong actual native/linked reset loop entry')
        raw = record['events']
        _need(len(raw) == 7 + stores + clears + 4*full, 'wrong complete access count')
        rows = _body_events(raw, record['marks'], runner.SEM, len(before[runner.SEM]))
        obs = w.Observation(_image(runner, fixture.layout, original), rows, after, pc, returned)
        count = w.verify(fixture, cut, obs, linked_store_pc=(linked_sh if child and
                         phase is w.Phase.BEFORE_FILL_STORE else None))
        summaries.append(dict(index_stores_verified=stores, raw_events=len(raw),
                              body_events=count, cursors=_cursors(after), returned=returned))
    _need(summaries[0] == summaries[1], 'reset summaries differ by side')
    return summaries[1]


# Recorded cold boot is a different entry. Check its producer's schema and
# counts without running it or treating its observations as reset traces.
_BOOT_LOOPS = {'small': (N, 0x84004ede), 'regular': (R, 0x84004f02), 'zero': (R, 0x84004f28)}
_BOOT_GETTERS = [[0x8a, 0x84004eca], [0x12, 0x84004eee], [0x1d, 0x84004f2c]]
_BOOT_FIELDS = {
    'secondary-pop-selector': (4, 0x1c), 'secondary-pop-companion': (4, 0),
    'secondary-put-selector': (4, 0x1d), 'secondary-put-companion': (4, 0),
    'regular-pop-selector': (4, 0x13), 'regular-pop-companion': (4, 0),
    'regular-put-selector': (4, 0x14), 'regular-put-companion': (4, 0),
    'secondary-pointer': (4, '8a'), 'regular-pointer': (4, '12'), 'last-pointer': (4, '1d'),
    'secondary-consumer': (2, 0), 'secondary-producer': (2, 0),
    'regular-consumer': (2, 0), 'regular-producer': (2, 0),
}


def _check_sequence(init):
    _need('sequence' in init and init.get('pointer_publications_match') is True,
          'expanded boot chronology needs actual pointer publication checks on both sides')
    sequence = init['sequence']
    select = lambda tag: [row[1:] for row in sequence if row[0] == tag]
    stores = select('store')
    _need(len(stores) == 15 and {r[0]: tuple(r[1:]) for r in stores} == _BOOT_FIELDS,
          'wrong expanded boot fixed-field store count or records')
    _need(select('getter') == _BOOT_GETTERS and
          select('fill') == [[k, n, init['loops'][k]['ordered']] for k, (n, _) in _BOOT_LOOPS.items()],
          'wrong expanded boot getter/fill records')
    waits = select('wait')
    _need(len(waits) == init['wait_entries'] and all(row == [100, 0x84004f16] for row in waits)
          and select('resident') == init['resident_reads'], 'wrong expanded boot wait/read records')
    _need(len(sequence) == 15 + len(_BOOT_GETTERS) + len(_BOOT_LOOPS) + len(waits)
          + len(init['resident_reads']), 'unexpected expanded boot sequence records')


def _boot_counts(boot, pair_sha, pins, syms):
    _need(boot['schema'] == 'w26-pool-cold/v1' and boot['pair'] == pair_sha and
          all(boot[k] is False for k in ('physical', 'forced_ready', 'observer_writes')),
          'cold boot record is not bound to this offline PAIR')
    rows = boot['initializer']
    expanded = any('sequence' in rows[side] for side in ('parent', 'child'))
    counts = {}
    for side in ('parent', 'child'):
        cohort, init = boot['cohorts'][side], rows[side]
        pre = cohort['pre']
        _need((pre['code']['sha256'], pre['runtime_data']['sha256']) == pins[side],
              'cold boot cohort did not use this published image')
        _need((cohort['allocated_id_count'], cohort['descriptor_count']) == (2048, 8192),
              'wrong downstream cold allocation/descriptor counts')
        _need(init['public'] == [['entry', 0, 0x84004e76, 0x84000170],
                                 ['returned', 0, 0x84000170, 0]]
              and [g[:2] for g in init['getters']] == _BOOT_GETTERS,
              'wrong cold caller or getter order')
        _need(init['rejoin_order'] == list(_BOOT_LOOPS) and set(init['loops']) == set(_BOOT_LOOPS),
              'wrong cold loop set or rejoin order')
        sources = [(s['loop'], s['entry'], s['count']) for s in init['sources']]
        _need(sources == ([(k, syms['w26_zero_fill' if k == 'zero' else 'w26_index_fill']['pc'], n)
                           for k, (n, _) in _BOOT_LOOPS.items()] if side == 'child' else []),
              'wrong cold linked source counts')
        for name, (n, join) in _BOOT_LOOPS.items():
            loop, parent = init['loops'][name], rows['parent']['loops'][name]
            _need((loop['halfwords'], loop['rejoin']) == (n, join) and loop['all_registers_matched'] is True
                  and all(loop[key] == parent[key] for key in ('ordered', 'contents')),
                  f'wrong recorded cold loop effects: {side}/{name}')
        reads = init['resident_reads']
        _need(reads and reads[-1][1] is True and any(v is False for _, v in reads)
              and all(pc in (0x84004f0a, 0x84004f16) and type(v) is bool for pc, v in reads)
              and type(init['wait_entries']) is int and init['wait_entries'] > 0,
              'missing ordinary cold wait/read evidence')
        if expanded:
            _check_sequence(init)
        counts[side] = dict(resident_reads=len(reads), waits=init['wait_entries'])
    if expanded:
        _need(rows['parent']['sequence'] == rows['child']['sequence'], 'cold chronology changed')
    return dict(schema=boot['schema'], expanded_sequence=expanded, fixed_stores_per_side=15 if expanded else None,
                getter_calls_per_side=3, fill_halfwords={k: n for k, (n, _) in _BOOT_LOOPS.items()},
                allocated_ids_per_side=2048, descriptor_events_per_side=8192, per_side=counts)


def actual_inputs():
    """Return compact verified summaries; raise on disagreement or missing inputs."""
    _need(os.environ.get('W26_ACTUAL') == '1', 'actual inputs require W26_ACTUAL=1')
    here = Path(os.environ['W26_HERE']).resolve()
    saved_path = sys.path[:]
    sys.path.insert(0, str(here))
    try:
        pair = import_module('pool_pair')
        runner = import_module('pool_reset')
        _need(pair.HERE == runner.HERE == here and
              all(Path(m.__file__).resolve() == here / f'{m.__name__}.py' for m in (pair, runner)),
              'use the canonical checkpoint modules')
        manifest, pair_sha = _read_record(here / 'PAIR.json')
        build = manifest['build']
        syms = build['symbols']
        _need(build['parent'] == pair.sha(pair.W25 / 'PAIR.json'), 'wrong predecessor PAIR')
        images = _views(pair)
        pins = {side: tuple(map(pair.digest, images[side])) for side in ('parent', 'child')}
        for side in pins:
            key = 'parent_code' if side == 'parent' else 'code'
            supplied = os.environ.get(f'W26_{side.upper()}_CODE')
            _need(pins[side][0] == build[key] and (not supplied or pair.sha(Path(supplied)) == pins[side][0]),
                  f'wrong published {side} CODE')
        boot, boot_sha = _read_record(here / 'BOOT.json')
        cold = _boot_counts(boot, pair_sha, pins, syms)
        cold['record_sha256'] = boot_sha  # provenance, not an accepted-digest constant
        sh = _linked_store(images['child'][0], pair.BASE, syms['w26_index_fill'])
        ownership = w.Ownership(initialized=True, pre_use=True, cpu_owned=True, healthy=True, outstanding=0)
        cases = {}
        for swapped in (False, True):
            scene = runner.Scene(hart=0, swapped=swapped, stats=False, last=True)
            cases['swapped' if swapped else 'normal'] = {
                case[0] or 'caller': _case(runner, images, syms, scene, ownership, case, sh) for case in _CASES
            }
        return dict(schema='w26-reset-actual/v1', pair_sha256=pair_sha, recorded_boot=cold,
                    public_reset=dict(hart=0, prior_halfwords_verified_per_case=N,
                                      regular_halfwords_unchanged_per_case=R, full_guards_unchanged=True,
                                      guard_bytes_per_region=[_HEAD, _SMALL_BYTES - _HEAD - 2*N],
                                      cases=cases),
                    limits=dict(physical=False, handoff=False, fixture_outstanding=ownership.outstanding))
    finally:
        sys.path[:] = saved_path


if __name__ == '__main__':
    print(json.dumps(actual_inputs(), separators=(',', ':'), sort_keys=True))
