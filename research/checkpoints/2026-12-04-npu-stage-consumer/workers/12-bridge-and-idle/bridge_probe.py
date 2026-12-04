#!/usr/bin/env python3
"""Run with the coordinator's stage_build/stage_guest and reader fixture on PYTHONPATH.

Uses temporary build/publication dirs. Prints observations on success; no receipt writes.
Gate trials stop before the detour body executes. Service trials start at e514, not reset
or e51e: both primary-call pairs are checked in CODE, not serviced by this probe.
"""
import argparse
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
from tempfile import TemporaryDirectory

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE
from unicorn.riscv_const import UC_RISCV_REG_MSTATUS
from emulation_layout import STATE
from reader_build import get, parent
from reader_guest import r
import stage_build
import stage_guest
from bridge_oracle import (BOOT, BUDGET, CODE, CURSOR, ENTRY, FEATURE, FEATURE_CELL, FIFO, FRAME,
                           FREE, LIVE, NATIVE_WORK, OUTER_GATE, POLL, POOL, PRIMARY, SCHED, SITE,
                           START_GATE, STATS, TAIL, TICK_OFF, WORK_OFF, check_trace, gate_path,
                           jump, metadata_addr, need, scheduler_words)

# Native gate inputs (s3/s5), selected gate inputs and park bookkeeping (s8).
PROTECTED = ((0x3e904708, 4), (0x3e9046f8, 1), (0x3e9046f0, 4), (0x3e9046ec, 4),
             (0x3e906104, 4), (STATE, 4), (STATE + 20 + 4*3, 4))
SP = r.TOP + 0x4000 - 0x30   # mapped/canary-checked worker-stack lane from s7


def digest(b):
    return sha256(b).hexdigest()


def text(code, a, b):
    return code[a-CODE:b-CODE]


def identify(raw, live, info):
    need(r.CODE == CODE and (info['site'], info['entry'], info['resume']) == (SITE, ENTRY, TAIL),
         'Wrong worker/bridge locations')
    need(all(a[0] == b[0] for a, b in zip(raw, live)), 'Published CODE is not the checked raw CODE')
    selected, reader, new = [pair[0] for pair in raw]
    end = ENTRY + info['body_bytes']
    consume = info['symbols']['rxs_consume']
    need(ENTRY < consume < end <= CODE + len(new) and info['symbols']['w1700k_stage_enter'] == ENTRY and
         digest(text(new, ENTRY, end)) == info['body_sha256'], 'Wrong bridge body')
    need(jump(SITE, text(new, SITE, SITE+4)) == ENTRY and reader[:SITE-CODE] == new[:SITE-CODE] and
         text(reader, SITE+4, ENTRY) == text(new, SITE+4, ENTRY) and
             reader[end-CODE:] == new[end-CODE:], 'Unexpected raw CODE overlay')
    prior_data, new_data = raw[1][1], raw[2][1]
    need(len(prior_data) == len(new_data) == 0x6480 and
         prior_data[:0x6440] == new_data[:0x6440] and prior_data[0x6460:] == new_data[0x6460:] and
         prior_data[0x6440:0x6460] == sha256(reader).digest() and
         new_data[0x6440:0x6460] == sha256(new).digest(), 'Unexpected raw DATA overlay')
    need(text(selected, BOOT, 0x8400e7f0) == text(reader, BOOT, 0x8400e7f0),
         'Reader baseline changed the selected worker')
    need(text(selected, FEATURE, SITE+4).hex() == '83c70a000547631ef710174b8fba',
         'Unexpected selected feature/entry instructions')
    for site, target in PRIMARY.items():
        need(jump(site, text(selected, site, site+4), 1) == target, 'Changed primary call')

    # Same selected detour receipt pattern as s8, identified by the core-3 sites.
    hooks = get(parent.i['RAW'] / 'manifest.json')['hooks']
    gates = {}
    for site in (START_GATE, OUTER_GATE):
        matches = [row for row in hooks if row['site'] == site]
        need(len(matches) == 1, f'Missing selected gate at {site:#x}')
        row, b = matches[0], text(selected, site, site+4)
        target = jump(site, b)
        need(target == row['target'] and b.hex() == row['after'] and CODE <= target and
             (target+12 <= SITE or SITE+4 <= target) and (target+12 <= ENTRY or end <= target),
             'Changed/overlapped selected gate target')
        prefix = text(selected, target, target+12)
        need(len(prefix) == 12 and all(text(x, target, target+12) == prefix for x in (reader, new)),
             'Changed selected gate entry code')
        gates[site] = target
    return gates, consume, end


def overlaps(a, n, ranges):
    return any(a < b+m and b < a+n for b, m in ranges)


@contextmanager
def hold_gates(u):
    def snapshot():
        return tuple(bytes(u.mem_read(a, n)) for a, n in PROTECTED)
    before = snapshot()

    def guard(vm, op, a, n, value, _):
        need(not overlaps(a, n, PROTECTED), f'Prohibited gate/READY write at {a:#x}')
    h = u.hook_add(UC_HOOK_MEM_WRITE, guard)
    try:
        yield
        need(snapshot() == before, 'Gate/READY state changed in the fixture')
    finally:
        u.hook_del(h)


def gate_trial(pair, site, target):
    d = stage_guest.Consumer(*pair)
    d.phase, d.hart = 'staging', 3
    u = d.u
    ra = 0x51000000
    u.reg_write(r.R[1], ra)
    u.reg_write(r.R[2], SP)
    expect = gate_path(site, target)
    seen = []

    def step(vm, pc, size, _):
        need(len(seen) < len(expect) and pc == expect[len(seen)], 'Unexpected gate routing')
        seen.append(pc)
        if pc == target:
            reg = lambda i: vm.reg_read(r.R[i])
            if site == START_GATE:
                need((reg(12), reg(13), reg(14), reg(2)) == (0x3e904708, 0x3e9046f0, 3, SP-0x80),
                     'Wrong native startup gate inputs')
            else:
                need((reg(15), reg(2)) == (0x3e9046f8, SP), 'Wrong native outer gate inputs')
            need(reg(1) == ra, 'Gate detour unexpectedly linked')
            vm.emu_stop()  # target observed, not executed

    with hold_gates(u):
        h = u.hook_add(UC_HOOK_CODE, step)
        try:
            u.emu_start(expect[0], 0, count=128)
        finally:
            u.hook_del(h)
    need(seen == expect and u.reg_read(r.PC) == target, 'Gate route not completed')
    return seen


def observe(d, feature, gates, consume, end, limit):
    u = d.u
    t = {k: [] for k in ('prefix', 'feature_reads', 'marks', 'path', 'work_reads', 'stores',
                          'frame_writes', 'entry', 'consume', 'c_returns', 'calls', 'frees')}
    t.update(stage_access=False, loaded=None)
    reg = lambda i: u.reg_read(r.R[i])
    val = lambda a, n: r.rd(u, a, n)
    snap = lambda: (tuple(reg(i) for i in range(32)), bytes(u.mem_read(SP, FRAME)))
    t['start'] = snap()
    stage_ranges = ((FIFO, 4), (CURSOR, 2), (BUDGET, 2), (POOL, 4), (STATS, 4),
                    (val(FIFO, 4), 12*128), (val(STATS, 4)+0x88, 0x3c))
    forbidden = {BOOT, START_GATE, OUTER_GATE, *gates.values(), *PRIMARY}
    marks = {SITE: 'site', ENTRY: 'bridge', consume: 'consume'}
    prev = pending = None

    def step(vm, pc, size, _):
        nonlocal prev, pending
        need(pc not in forbidden, f'Isolated test reached an earlier call/gate at {pc:#x}')
        if pending is not None:
            p, off, n, value = pending
            need(val(SP + off, n) == value, f'Idle store at {p:#x} did not retire')
            t['stores'].append(pending)
            pending = None
        if len(t['prefix']) < 4:
            t['prefix'].append(pc)
        if pc == 0x8400e518:
            t['loaded'] = reg(15)
        if pc in marks:
            t['marks'].append(marks[pc])
        if pc == ENTRY:
            t['entry'].append((snap(), prev))
        if t['consume'] and pc == t['consume'][0][1]:
            t['c_returns'].append((pc, reg(2)))
        if pc == consume:
            need(prev is not None and ENTRY <= prev[0] < end, 'Unexpected caller of rxs_consume')
            t['consume'].append((reg(2), reg(1), val(reg(2)+12, 4), sum(prev)))
        if t['calls'] and t['calls'][-1][3] is None and pc == t['calls'][-1][2]:
            t['calls'][-1][3] = reg(10)
        if pc == SCHED:
            need(not t['calls'] or t['calls'][-1][3] is not None, 'Previous scheduler call still pending')
            t['calls'].append([tuple(reg(i) for i in range(10, 18)) + (val(reg(2), 4),),
                               reg(2), reg(1), None])
        if pc == FREE:
            t['frees'].append(reg(10))
        if pc in (TAIL, NATIVE_WORK):
            need('tail' not in t, 'Repeated worker continuation')
            t['tail'] = snap()
        if 'tail' in t:
            t['path'].append(pc)
        if pc == POLL:
            t['poll'] = snap()
            vm.emu_stop()
        prev = (pc, size)

    def mem(vm, op, a, n, v, _):
        nonlocal pending
        pc = vm.reg_read(r.PC)
        if feature != 1 and overlaps(a, n, stage_ranges):
            t['stage_access'] = True
        if overlaps(a, n, ((FEATURE_CELL, 1),)):
            need(op != UC_MEM_WRITE, 'Guest wrote the feature byte')
            t['feature_reads'].append((pc, a, n, val(a, n)))
        if op != UC_MEM_WRITE and pc in (TAIL, NATIVE_WORK):
            t['work_reads'].append((pc, a, n, val(a, n)))
        if op == UC_MEM_WRITE and overlaps(a, n, ((SP, FRAME),)):
            if 'tail' not in t:
                t['frame_writes'].append((a-SP, n))
            else:
                need(pending is None, 'Multiple pending idle stores')
                pending = (pc, a-SP, n, v & ((1 << (8*n))-1))

    hk = u.hook_add(UC_HOOK_CODE, step)
    hm = u.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, mem)
    try:
        u.emu_start(FEATURE, 0, count=limit)
    finally:
        u.hook_del(hm)
        u.hook_del(hk)
    need('poll' in t and pending is None and u.reg_read(r.PC) == POLL,
         f'No outer boundary at {u.reg_read(r.PC):#x}; unreturned calls are not failure returns')
    return t


def service_trial(pair, new, feature, queued, work, gates, consume, end, limit):
    d = stage_guest.Consumer(*pair)
    u = d.u
    tick = 0xfc
    with hold_gates(u):
        d.prepare(511, 2, 0)
        if queued:
            need(stage_guest.indicate(d) == 0, 'Native indication did not prepare the queue')
        fifo, head, pool, stats = r.rd(u, FIFO), r.rd(u, CURSOR, 2), r.rd(u, POOL), r.rd(u, STATS)
        need(head < 128, 'Unexpected staging cursor')
        slots = [fifo + 12*((head+i) % 128) for i in range(2)]
        items = [bytes(u.mem_read(a, 12)) for a in slots]
        args, ids = [], []
        if queued:
            need([unpack_from('<IHHB', x) for x in items] == [(7, 1800, 984, 0x45), (13, 1800, 816, 0x4b)],
                 'Unexpected two-fragment staging records')
            ids = [7, 13]
            args = [scheduler_words(pool, x, r.rd(u, metadata_addr(pool, bid))) for x, bid in zip(items, ids)]
        else:
            need(not items[0][8] & 1, 'Empty case has owned head')

        offsets = (0x98, 0xbc, 0xc0)
        before = [r.rd(u, stats+a) for a in offsets]
        frame = bytearray(0xa5 ^ i for i in range(FRAME))
        frame[TICK_OFF] = tick
        frame[WORK_OFF:WORK_OFF+4] = work.to_bytes(4, 'little')
        u.mem_write(SP, bytes(frame))
        u.mem_write(FEATURE_CELL, bytes([feature]))  # ordinary feature byte, not a gate input
        d.phase, d.hart = 'staging', 3
        fixed = {**LIVE, 1: FEATURE if feature == 1 else 0x8400e4ee, 2: SP, 3: d.gp, 4: u.reg_read(r.R[4])}
        for i in range(1, 32):
            u.reg_write(r.R[i], fixed.get(i, 0x51000000+i))
        u.reg_write(UC_RISCV_REG_MSTATUS, 8)  # isolated hart services, as in s5
        t = observe(d, feature, gates, consume, end, limit)
        check_trace(t, feature=feature, work=work, tick=tick, new=new, args=args, ids=ids)
        retire = feature == 1 and queued
        need(r.rd(u, CURSOR, 2) == (head+2*retire) % 128 and
             [bytes(u.mem_read(a, 12)) for a in slots] ==
             ([b'\xff'*4 + bytes(5) + x[9:] for x in items] if retire else items), 'Wrong retired FIFO state')
        need([r.rd(u, stats+a) for a in offsets] ==
             [(b+x) & 0xffffffff for b, x in zip(before, (int(feature == 1 and not queued), 2*retire, 2*retire))],
             'Wrong empty/accepted-path counters')
    return dict(feature=feature, queued=queued, work=work, continuation=t['path'][0],
                idle_ticks=sum(off == TICK_OFF for _, off, _, _ in t['stores']),
                scheduler_words=[c[0] for c in t['calls']], returns=[c[3] for c in t['calls']], frees=t['frees'])


def run(limit):
    with TemporaryDirectory(prefix='stage-bridge-') as td:
        build, publish = (Path(td)/x for x in ('raw', 'live'))
        build.mkdir()
        publish.mkdir()
        *raw, info = stage_build.build(build)
        live, proof = stage_build.published(publish)
        receipt = Path(stage_build.__file__).with_name('STAGE_PAIR.json').read_bytes()
        need(proof == json.loads(receipt) and len(raw) == len(live) == 3, 'Missing bound publication')
        gates, consume, end = identify(raw, live, info)
        cases = [(0, True, 0), (2, True, 0x80000000)] + [
            (1, queued, work) for queued in (False, True) for work in (0, 0x80000000)]
        out = {}
        for name, i in (('selected', 0), ('consumer', 2)):
            out[name] = dict(gates={site: gate_trial(live[i], site, target) for site, target in gates.items()},
                             service=[service_trial(live[i], i == 2, *case, gates, consume, end, limit)
                                      for case in cases])
        return dict(receipt_sha256=digest(receipt),
                    raw_code_data=[[digest(x) for x in pair] for pair in raw],
                    live_code_data=[[digest(x) for x in pair] for pair in live], observations=out,
                    gate_scope='detour arrival only, before body executes',
                    service_scope='isolated hart-3 fixture at e514 to e4cc; feature and work deliberately seeded',
                    cold_admission_tested=False, physical=False)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--limit', type=int, default=500_000, help='instruction budget per service trial')
    a = p.parse_args()
    need(a.limit > 0, '--limit must be positive')
    print(json.dumps(run(a.limit), indent=2))
