#!/usr/bin/env python3
"""Offline qualification on the checkpoint Python import path.

Call run(selected_live, consumer_live) with the CODE/DATA pairs from
stage_build.published(tmp), not the raw build pairs. Consumer validates the
image inputs. The result is JSON-serializable. Only the public staging slice
is exercised; no images are built, provisioned or patched by this module.
"""
from hashlib import sha256
from struct import pack, unpack

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.riscv_const import UC_RISCV_REG_MSTATUS as STATUS

from stage_guest import Consumer, indicate
from many_fifo import IDS, flags, r
from emulation_layout import STATE

SCHED, DETOUR, PARK, BODY = (r.CODE + k for k in (0xf8be, 0x53a6, 0x44bd0, 0x54b00))
AFTER_HART_CSR = r.CODE + 0x4216
HEAD, N = 511, 2                 # wrap host, staging, and free-ID cursors
CURSOR, INDEX, FAULT = r.STAGE_OUT, r.MMIO + 0x188, STATE + 16
FULL, OTHER, BIT = 0xffffffff, 1 << 31, 1 << 3
CTRL, DONE = 0x38, 0x204           # channel 3 control and common W1C DONE offsets
GATES = ((r.DATA + 0x4708, 4), (r.DATA + 0x46f8, 1),
         (r.DATA + 0x46f0, 4), (STATE + 0x100, 44))


def need(ok, reason):
    if not ok:
        raise AssertionError(reason)


def jal0(pc, word):
    need(word & 0xfff == 0x06f, f'Expected installed JAL x0 at {pc:#x}: {word:#x}')
    off = ((word >> 31) << 20 | (word >> 21 & 1023) << 1 |
           (word >> 20 & 1) << 11 | (word >> 12 & 255) << 12)
    return pc + off - ((off >> 20) << 21)


def _trial(pair, replacement, case):
    d = Consumer(*pair)
    u, m = d.u, d.copies
    def mem(a, n): return bytes(u.mem_read(a, n))
    def rd(a, n=4): return r.rd(u, a, n)
    def reg(k): return u.reg_read(r.R[k])
    def gate_bytes(): return [mem(a, n) for a, n in GATES]

    gates, gate_writes = gate_bytes(), []
    def gate_write(_u, _op, a, n, v, _): gate_writes.append([a, n, v])
    for a, n in GATES:
        u.hook_add(UC_HOOK_MEM_WRITE, gate_write, begin=a, end=a+n-1)

    d.prepare(HEAD, N, 1)
    need(indicate(d) == 0, 'Public decoder did not enqueue the packet')
    ok, wrong = case == 'resume', case == 'wrong-hart'
    if case == 'returned-reject':
        # A separate control: model an owned lookahead descriptor, not a gate.
        r.put(u, r.RINGS[0] + 24*((HEAD+2) % 512), 1, 1)
    d.phase, d.hart = 'staging', 1 if wrong else 3
    need(rd(FAULT) == 0 and not m.events and not d.sem and not d.returned,
         'Not a fresh guarded-copy fixture')
    need(rd(r.DATA+0x21f0, 2) == 1, 'Unexpected retry budget in the packet fixture')
    binding = rd(DETOUR)
    helper = jal0(DETOUR, binding)
    need(r.CODE <= helper < r.CODE+len(pair[0]) and helper != DETOUR and
         mem(PARK, 4) == bytes.fromhex('0100fdbf'), 'Unbound copy helper/park')
    need((jal0(r.BLOCK, rd(r.BLOCK)) == BODY) if replacement else
         (rd(r.BLOCK) == 0xba8f4b17), 'Wrong consumer slice for this pair')

    ent = [r.STAGE+12*k for k in d.sidx]
    slot = [r.RINGS[0]+24*k for k in d.slidx]
    ids = list(IDS[:N])
    free = [r.FREE_IDS+2*((0x3fff+j) % 0x4000) for j in range(N)]
    meta = [rd(a) for a in d.bufs]
    def nc(a): return (a & 0x3fffffff) | 0x80000000
    transfers = [[nc(b)+128, nc(a), ln] for b, a, ln in zip(d.bufs, d.hosts, d.split)]
    abi = [[src, r.TOTAL, 0, 0, 0, flags(N, j)>>2, ln, j, meta[j]]
           for j, (src, _, ln) in enumerate(transfers)]
    for j, a in enumerate(ent):
        need(mem(a, 12) == pack('<IHHB3s', ids[j], r.TOTAL, d.split[j],
                                flags(N, j)|1, b'\xa5'*3) and not rd(slot[j]) & 1
             and mem(d.hosts[j], 4096) == b'\xa5'*4096, 'Bad packet/host initial state')

    def shared():
        return dict(cursor=rd(CURSOR, 2), stage_in=rd(r.STAGE_IN, 2),
                    records=[mem(a, 12).hex() for a in ent],
                    free_ids=[rd(a, 2) for a in free], free_count=rd(d.gp+0x7e4),
                    index=rd(INDEX), descriptors=[mem(a, 24).hex() for a in slot],
                    pages=[sha256(mem(a, 4096)).hexdigest() for a in d.hosts])

    before = shared()
    need(before['index'] == HEAD and before['cursor'] == d.stage_head and
         before['free_ids'] == [0xffff]*N, 'Bad initial indices or free table')
    calls, helpers, effects, park, body_hits, cuts = [], [], [], [], [], []
    fault_writes, hart_reads = [], []
    last, stop, target = 0, None, 0

    def note(tag, a, n, v):
        effects.append([tag, a, n, v, last, m.copies, bool(m.control & 2)])

    def write(_u, _op, a, n, v, tag):
        v &= (1 << (8*n))-1
        if tag == 'fault':
            fault_writes.append([last, a, n, v])
        else:
            note(tag, a, n, v)

    def enter(pc, count, stack=False):
        words = [reg(i) for i in range(10, 10+count)]
        return dict(pc=pc, ra=reg(1), sp=reg(2), ret=None,
                    args=words+([rd(reg(2))] if stack else []))

    def step(vm, pc, _, _data):
        nonlocal last, stop
        prev, last = last, pc
        for rows in (calls, helpers):
            if rows:
                row = rows[-1]
                if row['ret'] is None and pc == row['ra'] and reg(2) == row['sp']:
                    row['ret'] = reg(10)
                    if rows is calls:
                        note('return', SCHED, 0, row['ret'])
        if pc == BODY:
            body_hits.append(pc)
        if pc == SCHED:
            need(not calls or calls[-1]['ret'] is not None, 'Reentered unreturned scheduler')
            calls.append(enter(pc, 8, True))
        if pc == helper:
            need(prev == DETOUR, 'Did not enter helper through installed detour')
            helpers.append(enter(pc, 4))
        if pc == AFTER_HART_CSR and helpers and helpers[-1]['ret'] is None:
            hart_reads.append([pc, reg(10)])
        if pc == r.FREE:
            note('free', pc, 0, reg(10))
        if pc in (PARK, PARK+2):
            park.append(pc)
            if len(park) == 3:    # execute the actual nop/back-edge once
                stop = ('park', pc)
        if (target and m.launches == 1 and m.post_reads == target and
                m.events[-1][:2] == ('read', DONE if target == 2 else CTRL)):
            # At the instruction *after* the observed MMIO read.
            stop = ('poll', pc)
        if stop is not None:
            vm.emu_stop()

    for tag, a, n in [('stage', r.STAGE, 128*12), ('cursor', CURSOR, 2), ('fault', FAULT, 4),
                      ('id', r.FREE_IDS, 32768), ('mmio', r.MMIO, 4096)] + [
                          ('host', a, 512*24) for a in r.RINGS]:
        u.hook_add(UC_HOOK_MEM_WRITE, write, user_data=tag, begin=a, end=a+n-1)
    u.hook_add(UC_HOOK_CODE, step)

    # Same live-ins as the native slice, including its real +0x30 work word.
    # Seed the worker *once*. Subsequent starts use the stopped PC and live regs.
    sp = r.TOP+0x4000
    for k in range(1, 32):
        u.reg_write(r.R[k], 0x51000000+k)
    for k, v in {1:r.STOP, 2:sp, 3:d.gp, 9:0x3fffffff, 19:0x40000000,
                 20:r.DATA+0x4594, 23:0x2000, 24:r.DATA+0x396c, 26:r.PTR[1]}.items():
        u.reg_write(r.R[k], v)
    u.mem_write(sp-0x400, b'\xa5'*0x500)
    r.put(u, sp+0x30, 1)
    u.reg_write(STATUS, 8)

    def drive(pc, expected):
        nonlocal stop
        stop = None
        u.emu_start(pc, r.LOOP, count=200000)
        end = u.reg_read(r.PC)
        why = stop[0] if stop and stop[1] == end else 'loop' if end == r.LOOP else 'unexpected stop'
        need(why == expected, f'{case}: expected {expected}, got {why} at {end:#x}; calls={calls}')
        return end

    def witness(pc):
        need(not gate_writes and gate_bytes() == gates, 'READY/admission cells changed')
        return dict(pc=pc, sp=reg(2), mstatus=u.reg_read(STATUS), fault=rd(FAULT),
                    ctrl=m.control, done=m.done, launches=m.launches, copies=m.copies,
                    post_reads=m.post_reads, dma_events=len(m.events), effects=len(effects),
                    calls=[x.copy() for x in calls], helpers=[x.copy() for x in helpers],
                    shared=shared())

    def retained(pc, fault):
        w = witness(pc)
        need(w['shared'] == before and not effects and not d.returned and not d.sem and
             not m.copies and not m.completed and w['fault'] == fault and not w['mstatus'] & 8 and
             bool(fault_writes) == bool(fault) and hart_reads and hart_reads[-1][1] == d.hart and
             len(calls) == len(helpers) == 1 and calls[0]['args'] == abi[0] and
             helpers[0]['args'] == [3]+transfers[0] and
             calls[0]['ret'] is helpers[0]['ret'] is None,
             f'{case}: no held call or resource changed before release: {w}')
        return w

    pc = r.BLOCK
    if ok:
        m.idle_at, m.early_done = None, False
        cmd = transfers[0][2] << 16 | 0x23
        for target, reads in ((2, [('read', DONE, OTHER)]*2),
                              (4, [('read', DONE, OTHER|BIT), ('read', CTRL, cmd)]*2)):
            if target == 4:
                m.done |= BIT       # early DONE in the device, not guest RAM or an IRQ
                start = len(m.events)
            pc = drive(pc, 'poll')
            if target == 2:
                start = m.events.index(('write', CTRL, cmd))+1
            need(m.events[start:] == reads and m.launches == 1 and m.control == cmd and
                 not m.finished and m.done == (OTHER if target == 2 else OTHER|BIT),
                 'No retired polling of the held model state')
            cuts.append(retained(pc, 0))
        target, m.idle_at = 0, m.post_reads+1  # normal copy/idle/ACK on later MMIO reads
    if wrong:
        pc = drive(pc, 'park')
        final = retained(pc, 1)
        need(park == [PARK, PARK+2, PARK] and not m.events and not m.launches and
             not m.control and m.done == OTHER, 'Did not park before touching GDMA')
    else:
        pc = drive(pc, 'loop')
        final = witness(pc)
        need(reg(2) == sp and rd(sp+0x30) == 1 and rd(FAULT) == 0 and not fault_writes and not park,
             'Worker did not resume normally with its original frame')
        attempts = 1 if ok else 2
        ret = 0 if ok else FULL
        need([(c['args'], c['ret']) for c in calls] == [(a, ret) for a in abi for _ in range(attempts)],
             f'{case}: unexpected real scheduler returns: {calls}')
        want, dma_writes = [], []
        for j, (src, dst, ln) in enumerate(transfers):
            if ok:
                ctrl, info, extra, dest, _, _ = unpack('<6I', mem(slot[j], 24))
                need(ctrl & 0x3fffffff == 1 | (ln<<1) | (r.TOTAL<<15) | (j<<29) and
                     info >> 29 == N and extra == meta[j] and dest == dst, 'Wrong host descriptor')
                want += [['host', slot[j]+8, 4, extra], ['host', slot[j]+4, 4, info],
                         ['host', slot[j], 4, ctrl], ['mmio', INDEX, 4, (HEAD+j+1)%512]]
                dma_writes += [('write', DONE, BIT), ('write', 0x30, src), ('write', 0x34, dst),
                               ('write', CTRL, ln<<16 | 0x23), ('write', DONE, BIT)]
            else:
                need(mem(slot[j], 24).hex() == before['descriptors'][j], 'Rejected slot was published')
            for _ in range(attempts):
                if not ok:
                    want += [['mmio', INDEX, 4, (HEAD-1)%512], ['mmio', INDEX, 4, HEAD]]
                want.append(['return', SCHED, 0, ret])
            want += [['free', r.FREE, 0, ids[j]], ['id', free[j], 2, ids[j]],
                     ['stage', ent[j], 4, FULL], ['stage', ent[j]+4, 4, 0], ['stage', ent[j]+8, 1, 0]]
            payload = d.parts[j] if ok else b''
            need(mem(d.hosts[j], 4096) == payload+b'\xa5'*(4096-len(payload)) and
                 mem(ent[j], 12) == b'\xff'*4+bytes(5)+b'\xa5'*3, 'Wrong byte-level outcome')
        next_stage = (d.stage_head+N)%128
        want.append(['cursor', CURSOR, 2, next_stage])
        need([e[:4] for e in effects] == want and not any(e[6] for e in effects),
             f'{case}: incorrect write count, width or order: {effects}')
        need(d.returned == ids and [rd(a, 2) for a in free] == ids and
             rd(d.gp+0x7e4) == before['free_count']+N and rd(CURSOR, 2) == rd(r.STAGE_IN, 2) == next_stage and
             rd(INDEX) == ((HEAD+N)%512 if ok else HEAD) and
             d.sem == [['request',3,24], ['grant',3,24], ['release',3,24]]*N,
             'Cleanup or index store did not retire exactly once')
        if ok:
            need(m.launches == m.copies == N and m.completed == transfers and m.finished and
                 not m.control & 2 and m.done == OTHER and not m.overwrote_busy and
                 not m.irq_enabled_accesses and [e[5] for e in effects if e[0]=='host'] == [1]*3+[2]*3 and
                 [h['args'] for h in helpers if h['ret'] is not None] == [[3]+x for x in transfers] and
                 len(helpers) == N and [e for e in m.events if e[0]=='write'] == dma_writes,
                 'Did not finish the original guarded transfers and acknowledge them')
        else:
            need(not helpers and not m.events and not m.launches and not m.copies, 'Reject touched GDMA')
    need(body_hits == ([BODY] if replacement else []), 'Did not exercise the intended consumer')
    return dict(hart=d.hart, detour=binding, helper=helper, body_hits=body_hits, park_pcs=park,
                hart_reads=hart_reads, fault_writes=fault_writes, before=before, cuts=cuts,
                final=final, effects=effects, gdma=m.events)


def run(selected_pair, new_pair):
    """Run the same real-packet witnesses on the selected and new live pair."""
    rows = {}
    cases = ('resume', 'wrong-hart', 'returned-reject')
    for name, pair in (('selected', selected_pair), ('new', new_pair)):
        rows[name] = dict(pair_sha256=[sha256(b).hexdigest() for b in pair],
                          **{case: _trial(pair, name=='new', case) for case in cases})
    for case in cases:
        a, b = rows['selected'][case], rows['new'][case]
        def aligned(x):
            return x['detour'], x['helper'], x['before'], x['final']['shared'], [e[:4] for e in x['effects']]
        need(aligned(a) == aligned(b), f'{case}: selected/new disagree on observable effects')
    return rows
