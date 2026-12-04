"""Identity, byte read-back and passive PC coverage checks (stdlib only)."""
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path

STAGE = Path('research/checkpoints/2026-12-04-npu-stage-consumer')
BOOT_FILE = STAGE / 'STAGE_BOOT.json'
BOOT_SCRIPT = STAGE / 'workers/09-boot-hart3/stage_boot.py'
SCHEMA = 'rx-primary-cold-observer/v1'
SCOPE = 'existing-stage-checked-publication/cold-closed-reset'

PAIR = dict(code='bbc22f7d427f8503bbfbe7013500ed22992658b7cdc8b442d4878b6aa4e093ad',
            data_raw='b7d5e65fcc854dc58a4e08516478b945002c73980565f68365c26de3cc60a7d1',
            data_published='700feb335103c7e7029cc544986cc22b540d7f805141a7531ecf0140a0253c8a')
EVENT_ID = '632537db6d9a9530274626b4f69efdc7593fa16a04cb5cc8c4f72d9598dcba43'
ENTRY = 0x8400a3f6
# The earlier worker checkpoints are named primary0/1 in STAGE_BOOT. They
# are NOT the JALs to the public entry; those are at e500 and e510 (RV32).
EARLY_POINTS = {'call_e4e0': (0x8400e4e0, 4), 'call_e4ea': (0x8400e4ea, 4)}
RX_CALLS = {'call_e500': (0x8400e500, 4), 'call_e510': (0x8400e510, 4)}
CALL_POINTS = {**EARLY_POINTS, **RX_CALLS}
POINTS = {**CALL_POINTS, 'public_entry_a3f6': (ENTRY, 2)}
CALL_SHA = {'0x8400e4e0': '5bf0e4e8d2e3cbcb97ecb7859ad07a797360dbbc889862d56733d8290f0fd055',
            '0x8400e4ea': '84f8dcddbb7ede7eec274db5ea62bed23e8c338c682970e6099a2547fc56d38e'}


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(raw):
    return sha256(raw).hexdigest()


def canonical(row):
    return (json.dumps(row, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('utf-8')


def check_pair(ids, code_sha, runtime_data_sha):
    need(ids == PAIR and (code_sha, runtime_data_sha) == (PAIR['code'], PAIR['data_published']),
         'Not the pinned stage CODE and checked-loader runtime DATA')


def check_copy(cpu, base, capacity, payload):
    """Check the entire initial window, including the non-payload padding."""
    n = len(payload)
    need(0 < n <= capacity, f'Invalid load extent at {base:#x}')
    actual = bytes(cpu.mem_read(base, capacity))
    need(actual == payload.ljust(capacity, b'\xcc'), f'Inexact pre-reset copy at {base:#x}')
    return dict(base=base, bytes=n, sha256=digest(actual[:n]))


def at(code, base, pc, size):
    i = pc - base
    need(0 <= i < i + size <= len(code), f'Watch outside CODE at {pc:#x}')
    return code[i:i+size]


def jal_target(pc, raw, rd):
    word = int.from_bytes(raw, 'little')
    reg = 'ra' if rd == 1 else f'x{rd}'
    need(len(raw) == 4 and (word & 0xfff) == (0x6f | rd << 7),
         f'Not a 32-bit JAL {reg} at {pc:#x}')
    d = ((word >> 31) << 20) | ((word >> 21 & 0x3ff) << 1) | ((word >> 20 & 1) << 11) | (word & 0xff000)
    return (pc + d - ((word >> 31) << 21)) & 0xffffffff


def jal_ra_target(pc, raw):
    return jal_target(pc, raw, 1)


def call_watch_bytes(code, base):
    result = {}
    for name, (pc, size) in CALL_POINTS.items():
        raw = at(code, base, pc, size)
        if name in EARLY_POINTS:
            need(digest(raw) == CALL_SHA[hex(pc)], f'Wrong early worker checkpoint at {pc:#x}')
        else:
            need(jal_ra_target(pc, raw) == ENTRY, f'Wrong public primary call at {pc:#x}')
        result[name] = raw
    return result


def watch_bytes(code, base):
    raw = at(code, base, ENTRY, 2)
    need(raw == bytes.fromhex('5d71'), 'Wrong public primary prologue')
    return {**call_watch_bytes(code, base), 'public_entry_a3f6': raw}


def check_spans(cpu, spans):
    for pc, raw in spans:
        need(bytes(cpu.mem_read(pc, len(raw))) == raw, f'Watch bytes differ at {pc:#x}')


def check_watched_memory(cpu, expected):
    check_spans(cpu, ((pc, expected[name]) for name, (pc, _) in POINTS.items()))


@contextmanager
def pc_counts(cpu, hook_code, *, points=POINTS, ranges=None):
    """Count exact instruction starts and optionally every instruction in given bodies."""
    ranges = {} if ranges is None else ranges
    need(points.keys().isdisjoint(ranges), 'Duplicate PC observer names')
    counts = dict.fromkeys((*points, *ranges), 0)
    handles = []

    def hit(vm, pc, size, name):
        if name in points:
            valid = (pc, size) == points[name]
        else:
            start, n = ranges[name]
            valid = start <= pc and pc + size <= start + n and (pc - start) % 2 == 0 and size in (2, 4)
        need(valid, f'Unexpected hook instruction at {pc:#x}: {size} bytes')
        counts[name] += 1

    try:
        for name, (pc, _) in points.items():
            handles.append(cpu.hook_add(hook_code, hit, user_data=name, begin=pc, end=pc))
        for name, (pc, size) in ranges.items():
            need(size > 0, f'Empty PC observer range at {pc:#x}')
            handles.append(cpu.hook_add(hook_code, hit, user_data=name, begin=pc, end=pc+size-1))
        yield counts
    finally:
        for handle in reversed(handles):
            cpu.hook_del(handle)


def closed_samples(samples):
    # Initial park query window, post-query, then one sample per strict command.
    need(canonical(samples) == canonical([dict(parked=[1]*8, admission=0)] * 5),
         'Parking/admission not stable across the closed reset samples')


def bind_stage_boot(saved_bytes, replay):
    # Compare all fields from the same instrumented stage run, not just 'compared'.
    need(canonical(replay) == saved_bytes, 'Same-run stage baseline differs from STAGE_BOOT.json bytes')
    need(replay.get('schema') == 'rx-stage-raw-reset/v1', 'Wrong stage boot identity')
    pub = replay.get('publication', {})
    need(replay.get('compared') == EVENT_ID and pub.get('via') == 'stage_build.published' and
         pub.get('consumer') == PAIR and {k: replay.get(k) for k in PAIR} == PAIR and
         replay['stage']['primary_call_sha256'] == CALL_SHA, 'Wrong stage boot identity')
    need(replay['pre_load_symbol_observers_only'] is True and
         all(replay[k] is False for k in ('post_load_elf', 'forced_irq', 'forced_ready', 'physical')),
         'Wrong baseline execution mode')
    closed_samples(replay['parked_samples'])
    need(replay['admission'] == 0 and replay['stage_hits'] == dict(detour=0, linked_body=0),
         'Stage baseline did not stay closed')
    return dict(sha256=digest(saved_bytes), schema=replay['schema'], compared_events_id=replay['compared'])


def check_counts(counts, keys):
    need(counts.keys() == set(keys) and all(type(n) is int and n >= 0 for n in counts.values()),
         'Missing or invalid PC counts')


def require_zero_counts(counts, keys):
    check_counts(counts, keys)
    need(not any(counts.values()), f'Unexpected execution in closed replay: {counts}')


def closed_counts(whole_boot, hart3_worker, trace):
    for counts in (whole_boot, hart3_worker):
        check_counts(counts, POINTS)
    need(all(hart3_worker[name] <= whole_boot[name] for name in POINTS),
         'Hart3 worker counts are not a subset of this replay')
    for name, label in (('call_e4e0', 'primary0'), ('call_e4ea', 'primary1'),
                        ('call_e500', 'before_stage0'), ('call_e510', 'before_stage1')):
        need(trace['not_taken'][label] == [POINTS[name][0], hart3_worker[name]],
             'Hart3 call counts disagree with the same-run gate trace')
    require_zero_counts(whole_boot, POINTS)
    return dict(whole_native_boot=dict(whole_boot), hart3_worker=dict(hart3_worker))


def compare_receipt(saved_bytes, fresh_cold, schema, scope):
    """The comparator must come from this CLI's fresh replay, not a supplied report."""
    need(fresh_cold.get('schema') == schema and fresh_cold.get('scope') == scope,
         'Comparator is not a cold replay result for this scope')
    need(saved_bytes == canonical(fresh_cold), 'Not this cold replay receipt (no isolated evidence accepted)')


def compare_cold_receipt(saved_bytes, fresh_cold):
    compare_receipt(saved_bytes, fresh_cold, SCHEMA, SCOPE)
