#!/usr/bin/env python3
"""Extract the original RV32 caller in its known text span; replay it offline."""
import argparse
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import tempfile

CODE, DATA = 0x84000000, 0x3e900000
READER, PHASE_TEST, RET = 0x8400c284, 0x8400c2de, 0x8400c506
WORKER, TEXT_END = 0x8400cd1a, 0x8400cdc6  # s9, exclusive end
CELL_SETUP, START_POLL, LOOP_SETUP = 0x8400cd2e, 0x8400cd3e, 0x8400cd82
POLL, CALL, RESUME, DELAY = 0x8400cd8a, 0x8400cd8e, 0x8400cd92, 0x8400cd94
DEC, SAVE, AGAIN, REPOLL, IDLE = 0x8400cd98, 0x8400cd9a, 0x8400cd9c, 0x8400cd9e, 0x8400cda2
RUN_CELL, START_CELL, ADM = 0x3e9046f0, 0x3e9046ec, 0x3e906104
PROTECTED = (RUN_CELL, START_CELL, ADM)
SELECTED_GATES = {START_POLL:0x84045fec, POLL:0x840460f8, REPOLL:0x84046204}
LIVE = {8: 999, 9: RUN_CELL, 18: 0x2000}  # checked after executing s9's initializers
CASES = ('stale', 'empty', 'address-stale', 'normal')
READER_BUDGET, BACKOFF_COUNT = 150000, 10000
MASK = 0xffffffff
hx = hex
# All and only the 32-bit instruction starts in s9. All remaining starts are 16-bit.
WIDE = frozenset(CODE + off for off in (
    0xcd1e, 0xcd2e, 0xcd32, 0xcd36, 0xcd3a, 0xcd4c, 0xcd50, 0xcd54, 0xcd5a, 0xcd5e,
    0xcd6a, 0xcd6e, 0xcd72, 0xcd76, 0xcd7a, 0xcd7e, 0xcd82, 0xcd8e, 0xcd94,
    0xcda6, 0xcdaa, 0xcdb0, 0xcdb4, 0xcdc0))
# Encodings of the executed setup/poll/return/delay instructions, from s9.
OPS = {
    START_POLL: 0x409c, 0x8400cd40: 0xdffd, 0x8400cd42: 0x431c, 0x8400cd44: 0xdfed,
    LOOP_SETUP: 0x3e700413, 0x8400cd86: 0xc802, 0x8400cd88: 0x6909,
    POLL: 0x409c, 0x8400cd8c: 0xcb99, CALL: 0xcf6ff0ef, RESUME: 0xdd65,
    DELAY: 0x71090793, DEC: 0x17fd, SAVE: 0xce3e, AGAIN: 0xfff5,
    REPOLL: 0x409c, 0x8400cda0: 0xf7fd,
}


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def sext(v, n):
    return (v ^ (1 << (n - 1))) - (1 << (n - 1))


def insn(code, pc, limit=None):
    off = pc - CODE
    end = len(code) if limit is None else min(len(code), limit-CODE)
    need(not pc & 1 and 0 <= off <= end-2, 'PC outside allowed CODE: '+hx(pc))
    w, = struct.unpack_from('<H', code, off)
    if w & 3 != 3:
        return w, 2
    need(w & 31 != 31 and off+4 <= end, 'Not a complete RV32IMC instruction at '+hx(pc))
    return struct.unpack_from('<I', code, off)[0], 4


def jump(pc, w, n):
    if n == 4 and w & 127 == 0x6f:
        d = (w >> 31) << 20 | (w >> 21 & 1023) << 1 | (w >> 20 & 1) << 11 | w & 0xff000
        return w >> 7 & 31, (pc + sext(d, 21)) & MASK
    k = w & 0xe003
    if n == 2 and k in (0x2001, 0xa001):
        d = ((w >> 12 & 1) << 11 | (w >> 11 & 1) << 4 | (w >> 9 & 3) << 8 |
             (w >> 8 & 1) << 10 | (w >> 7 & 1) << 6 | (w >> 6 & 1) << 7 |
             (w >> 3 & 7) << 1 | (w >> 2 & 1) << 5)
        return int(k == 0x2001), (pc + sext(d, 12)) & MASK


def branch(pc, w, n):
    if n == 4 and w & 127 == 0x63 and (w >> 12 & 7) in (0, 1):
        d = (w >> 31) << 12 | (w >> 25 & 63) << 5 | (w >> 8 & 15) << 1 | (w >> 7 & 1) << 11
        return ('ne' if w & 0x1000 else 'eq'), w >> 15 & 31, w >> 20 & 31, (pc + sext(d, 13)) & MASK
    if n == 2 and w & 0xe003 in (0xc001, 0xe001):
        d = ((w >> 12 & 1) << 8 | (w >> 10 & 3) << 3 | (w >> 5 & 3) << 6 |
             (w >> 3 & 3) << 1 | (w >> 2 & 1) << 5)
        return ('ne' if w & 0x2000 else 'eq'), 8+(w >> 7 & 7), 0, (pc + sext(d, 9)) & MASK


def row(code, pc):
    w, n = insn(code, pc)
    return dict(pc=hx(pc), size=n, bytes=w.to_bytes(n, 'little').hex())


def pcaddr(text, pc, reg):
    w, n = text[pc]
    j, m = text[pc+4]
    need(n == m == 4 and w & 127 == 0x17 and j & 0x707f == 0x13 and
         (w >> 7 & 31) == (j >> 7 & 31) == (j >> 15 & 31) == reg,
         'Not the cited AUIPC/ADDI at '+hx(pc))
    return (pc + (w & 0xfffff000) + sext(j >> 20, 12)) & MASK


@dataclass(frozen=True)
class Site:
    start: int
    link: int
    resume: int
    form: str

    def describe(self, code):
        return dict(start=hx(self.start), link=hx(self.link), target=hx(READER),
                    resume=hx(self.resume), form=self.form, bytes=row(code, self.link)['bytes'],
                    return_branch=row(code, self.resume), window_base=hx(POLL),
                    window=code[POLL-CODE:IDLE-CODE].hex())


def references(code):
    """Only decode instruction starts in the independently identified s9 .text span."""
    need(len(code) >= TEXT_END-CODE, 'Missing caller text')
    text, pc = {}, WORKER
    checked = code[START_POLL-CODE] & 3 == 3
    wide = WIDE | set(SELECTED_GATES) if checked else WIDE
    while pc < TEXT_END:
        w, n = insn(code, pc, TEXT_END)
        need(n == (4 if pc in wide else 2), 'Different caller layout at '+hx(pc))
        text[pc] = w, n
        pc += n
    for at, w in OPS.items():
        if checked and any(start <= at < start+4 for start in SELECTED_GATES):
            continue
        need(text[at][0] == w, 'Different caller instruction at '+hx(at))
    if checked:
        for start,dest in SELECTED_GATES.items():
            need(jump(start,*text[start])==(0,dest),'Different checked gate at '+hx(start))
    need(pcaddr(text, CELL_SETUP, 9) == RUN_CELL and pcaddr(text, CELL_SETUP+8, 14) == START_CELL,
         'Different caller poll cells')
    refs = [Site(at, at, at+n, 'jal' if n == 4 else 'c.jal') for at, (w, n) in text.items()
            if jump(at, w, n) == (1, READER)]
    need(refs == [Site(CALL, CALL, RESUME, 'jal')] and
         branch(RESUME, *text[RESUME]) == ('eq', 10, 0, POLL), 'Different original link or return branch')
    return refs


def reader_guard(code):
    need(insn(code, READER) == (0x7131, 2) and insn(code, RET) == (0x8082, 2) and
         insn(code, 0x8400c2da) == (0x4505, 2) and insn(code, 0x8400c4d0) == (0x4501, 2) and
         branch(PHASE_TEST, *insn(code, PHASE_TEST)) == ('ne', 14, 13, 0x8400c4ea),
         'Not the original reader (do not use the reader redirect)')


def branch_input(u, r, code, pc):
    w, n = insn(code, pc)
    op, x, y, target = branch(pc, w, n)
    a, b = [u.reg_read(r.R[k]) & MASK if k else 0 for k in (x, y)]
    taken = (a == b) if op == 'eq' else (a != b)
    return dict(**row(code, pc), op=op, regs=[x, y], values=[a, b],
                target=hx(target), fallthrough=hx(pc+n), taken=taken)


def observed_edge(edge, next_pc):
    need(hx(next_pc) == edge['target' if edge['taken'] else 'fallthrough'],
         'Native successor does not match decoded edge at '+edge['pc'])
    return dict(edge, next=hx(next_pc))


def step_to(u, r, pc, stop):
    need(u.reg_read(r.PC) == pc, 'Wrong initial PC for '+hx(pc))
    u.emu_start(pc, stop, count=1)
    need(u.reg_read(r.PC) == stop, 'Wrong successor for '+hx(pc))


def step_branch(u, r, code, pc):
    edge = branch_input(u, r, code, pc)
    step_to(u, r, pc, int(edge['target' if edge['taken'] else 'fallthrough'], 16))
    return observed_edge(edge, u.reg_read(r.PC))


def poll(g, r, code, pc, base_reg, cell):
    """Replay a checked c.lw a5,0(base) and the immediately following branch."""
    u = g.u
    need(u.reg_read(r.R[base_reg]) == cell, 'Wrong native polling base')
    need(insn(code, pc) == (0x401c | (base_reg-8)<<7, 2), 'Different polling load')
    value = r.rd(u, cell)
    g.poll_reads = reads = []
    try:
        step_to(u, r, pc, pc+2)
    finally:
        g.poll_reads = None
    need(reads == [(cell, 4)] and u.reg_read(r.R[15]) == value, 'Unexpected native polling read')
    return dict(load=dict(**row(code, pc), address=hx(reads[0][0]), width=reads[0][1], rd=15, value=value),
                branch=step_branch(u, r, code, pc+2))


def loop_context(g, r, code):
    # Local probe on untouched fixture cells, not entry via a scheduler.
    g.call(CELL_SETUP, end=START_POLL, count=4)
    u = g.u
    startup = [poll(g, r, code, START_POLL, 9, RUN_CELL)]
    if u.reg_read(r.PC) == 0x8400cd42:
        startup.append(poll(g, r, code, 0x8400cd42, 14, START_CELL))
    # Explicit slice at the post-log loop setup; do not run a cold busy wait.
    u.emu_start(LOOP_SETUP, POLL, count=3)
    live = {k: u.reg_read(r.R[k]) for k in LIVE}
    need(u.reg_read(r.PC) == POLL and live == LIVE and r.rd(u, u.reg_read(r.R[2])+16) == 0,
         'Incorrect native loop initialization')
    first = poll(g, r, code, POLL, 9, RUN_CELL)
    return dict(startup_prefix=startup, loop_init=[row(code,p) for p in (LOOP_SETUP, 0x8400cd86, 0x8400cd88)],
                live_ins={f'x{k}': hx(v) for k, v in live.items()}, loop_poll=first,
                slice_entry=('poll-fallthrough' if u.reg_read(r.PC) == CALL else 'explicit-at-jal'))


def backoff(g, r, code, full):
    u = g.u
    need(u.reg_read(r.R[18]) == 0x2000, 's2 was not preserved by the reader')
    step_to(u, r, DELAY, DEC)
    need(u.reg_read(r.R[15]) == BACKOFF_COUNT, 'Wrong original delay initialization')
    pcs = (DEC, SAVE, AGAIN)
    slot = u.reg_read(r.R[2]) + 0x1c
    iterations = BACKOFF_COUNT if full else 1
    steps, edges = 0, []

    def observe(vm, pc, n):
        nonlocal steps
        i, k = divmod(steps, 3)
        value = BACKOFF_COUNT - i - int(k != 0)
        need(i < iterations and pc == pcs[k] and n == 2 and vm.reg_read(r.R[15]) == value,
             'Unexpected native backoff sequence')
        if k == 2:
            need(r.rd(vm, slot) == value, 'Wrong native backoff stack store')
            if i in (0, iterations-1):
                edges.append(branch_input(vm, r, code, pc))
        steps += 1

    g.delay_watch = observe
    stop = REPOLL if full else DEC
    try:
        u.emu_start(DEC, REPOLL, count=iterations*3)
    finally:
        g.delay_watch = None
    end = u.reg_read(r.PC)
    need(steps == iterations*3 and end == stop and r.rd(u, slot) == BACKOFF_COUNT-iterations,
         'Native backoff did not reach the required bounded cut')
    edges = [observed_edge(e, end if i == len(edges)-1 else DEC) for i, e in enumerate(edges)]
    return dict(init=row(code, DELAY), s2=0x2000, initial=BACKOFF_COUNT, instructions=steps,
                iterations=iterations, remaining=BACKOFF_COUNT-iterations, stack_slot=hx(slot),
                body=[row(code,pc) for pc in pcs], branch_samples=edges, cut_pc=hx(end),
                poll=poll(g, r, code, REPOLL, 9, RUN_CELL) if full else None)


def exercise(r, code, data, site, mode, full_backoff=False):
    from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE

    class ThroughCaller(r.Guest):
        active = False
        delay_watch = None
        poll_reads = None

        def step(self, u, pc, n, opaque):
            if self.delay_watch is not None and DEC <= pc <= AGAIN:
                self.delay_watch(u, pc, n)
            if self.active:
                if self.phase_edge and 'next' not in self.phase_edge:
                    self.phase_edge = observed_edge(self.phase_edge, pc)
                if pc == PHASE_TEST:
                    need(self.phase_edge is None, 'Repeated reader phase test')
                    self.phase_edge = branch_input(u, r, code, pc)
                if pc in (site.link, READER, RET):
                    self.crossings.append((pc, n, u.reg_read(r.R[1]), u.reg_read(r.R[10])))
            super().step(u, pc, n, opaque)

        def call(self, pc, args=(), **kw):
            if pc != READER:
                return super().call(pc, args, **kw)
            need(not args and not kw and self.phase == 'indication', 'Unexpected reader invocation')
            u = self.u
            sp = u.reg_read(r.R[2])
            self.crossings, self.phase_edge = [], None
            self.active = True
            try:
                u.emu_start(site.start, site.resume, count=READER_BUDGET)
            finally:
                self.active = False
            ret = u.reg_read(r.R[10])
            xs = self.crossings
            need(u.reg_read(r.PC) == site.resume and u.reg_read(r.R[2]) == sp and
                 [t[0] for t in xs] == [site.link, READER, RET] and xs[0][1] == 4 and
                 xs[1][2] == xs[2][2] == site.resume and xs[2][3] == ret and
                 all(u.reg_read(r.R[k]) == v for k, v in LIVE.items()),
                 'Did not execute the linked native call and return with the loop context preserved')
            return ret

        def lock_io(self, *args):
            need(self.phase == 'init', 'Unexpected semaphore access during reader replay')
            super().lock_io(*args)

        def host_io(self, *args):
            need(self.phase == 'init', 'Unexpected host I/O during reader replay')
            super().host_io(*args)

    need(mode in CASES, 'Unknown trial')
    g = ThroughCaller(code, data)  # full loader publication, not the extraction span
    u = g.u

    def cells():
        return {hx(a): r.rd(u,a) for a in PROTECTED}

    unchanged = cells()

    def reject_store(vm, op, addr, n, value, opaque):
        raise ValueError('Native write to a protected cell: '+hx(addr))

    def record_read(vm, op, addr, n, value, opaque):
        if g.poll_reads is not None:
            g.poll_reads.append((addr,n))

    for a in PROTECTED:
        u.hook_add(UC_HOOK_MEM_WRITE, reject_store, begin=a, end=a+3)
    for a in (RUN_CELL, START_CELL):
        u.hook_add(UC_HOOK_MEM_READ, record_read, begin=a, end=a+3)
    g.init()
    # Producer inputs from s4. Deliberately do not call Guest.fixture (which sets FLAG).
    g.in_head, g.gen, g.serial, g.stage_head = 1535, 7, 0x415, 127
    g.rxd, g.adt, g.block = r.IND+8*g.in_head, r.ADDRESS+8*(g.serial&1023), r.BANK+3*128
    g.sidx, g.split, g.bufs = (127,0), r.SPLIT, [r.POOL+2048*k for k in r.IDS]
    headword = g.serial << 16 | 0x400
    phaseword = (((g.gen+int(mode=='stale'))&7) << 29) | int(mode!='empty')
    _, parts = r.stimulus(0)
    for a,v in ((r.IND_PTR,r.IND),(r.IND_IDX,g.in_head),(DATA+0x458c,r.ADDRESS),
                (DATA+0x396c,r.POOL&0x3fffffff),(DATA+0x4610,r.PORT),(DATA+0x2a9c,r.PORT+0x100),
                (DATA+0x2ce4,r.BANK),(DATA+0x4634,r.RECYCLE),(DATA+0x1ba8,6),
                (g.gp+0x7e0,r.FREE_IDS),(g.gp+0x7e4,7)):
        r.put(u,a,v)
    for a,v in ((r.STAGE_IN,127),(r.STAGE_OUT,127),(DATA+0x1f40,8191),(r.RECYCLE+16382,65535),
                (DATA+0x21f0,1),(g.gp+0x7d8,0x3fff)):
        r.put(u,a,v,2)
    r.put(u,r.IND_GEN,g.gen,1)
    r.put(u,DATA+0x3908,127,1)
    u.mem_write(r.FREE_IDS,b'\xff'*32768)
    u.mem_write(r.IND,struct.pack('<II',0,1<<29)*1536)
    r.put(u,g.rxd,headword)
    r.put(u,g.rxd+4,phaseword)
    r.put(u,g.adt,g.block)
    r.put(u,g.adt+4,((1+int(mode=='address-stale')) << 24) | (2 << 4))
    for j,p in enumerate(parts):
        r.put(u,g.block+24*j+4,(len(p)<<16)|(int(j==1)<<30))
        r.put(u,g.block+24*j+16,r.IDS[j],2)
        r.put(u,g.bufs[j],0x00140006+j)
        u.mem_write(g.bufs[j]+128,p)
    need(cells() == unchanged, 'Fixture setup changed a protected cell')
    inputs = dict(slot=hx(g.rxd), slot_bytes=bytes(u.mem_read(g.rxd,8)).hex(),
                  address_entry=hx(g.adt), address_bytes=bytes(u.mem_read(g.adt,8)).hex(),
                  block=hx(g.block), block_sha256=sha256(bytes(u.mem_read(g.block,128))).hexdigest(),
                  fragment_sha256=[sha256(bytes(u.mem_read(a+128,len(p)))).hexdigest()
                                   for a,p in zip(g.bufs,parts)])
    entry = loop_context(g, r, code)

    stats = r.rd(u,DATA+0x1f18)
    need(r.STATS <= stats <= r.STATS+0x3000-0x154, 'Expected mapped group-1 statistics')

    def state():
        return dict(stats=[r.rd(u,stats+i) for i in (0x144,0x148,0x14c)],index=r.rd(u,r.IND_IDX),
                    phase=r.rd(u,r.IND_GEN,1),batch=r.rd(u,DATA+0x3908,1),
                    address_tag=r.rd(u,g.adt+7,1), stage_in=r.rd(u,r.STAGE_IN,2),
                    stage_out=r.rd(u,r.STAGE_OUT,2), recycle_cursor=r.rd(u,DATA+0x1f40,2),
                    recycle_entry=r.rd(u,r.RECYCLE+16382,2))

    before = state()
    if mode == 'empty':
        g.phase = 'indication'
        g.call(READER)
    else:
        g.indication(mode)  # s4 assertions; the subclass enters via the actual jal.
    ret = u.reg_read(r.R[10])
    after = state()
    hit = mode != 'stale'
    need(g.phase_edge and g.phase_edge['values'] == [phaseword >> 29, g.gen] and
         g.phase_edge['taken'] == (not hit), 'Unexpected original phase-test operands/edge')
    need(ret == int(not hit) and (after['index'],after['phase'],after['batch']) ==
         ((0,0,0) if hit else (1535,7,127)), 'Different reader return/cursors: '+mode)
    deltas = [(a-b)&MASK for a,b in zip(after['stats'],before['stats'])]
    need(deltas == [1,int(hit),int(mode=='address-stale')], 'Different native stats increments: '+mode)
    acks = [] if not hit else [[0x8400c4e0,0x108,1535]]
    if mode in ('address-stale','normal'):
        acks.insert(0,[0x8400c4a0,0,headword])
    need(g.chip == acks and not (g.io or g.sem or g.copies.launches), 'Different producer/device boundary')
    if mode != 'normal':
        need(not (g.in_calls or g.writes or g.cache_ops) and after['stage_in'] == after['stage_out'] == 127 and
             (after['recycle_cursor'],after['recycle_entry']) == (8191,65535) and
             after['address_tag'] == (255 if mode=='address-stale' else before['address_tag']),
             'Unexpected payload work on miss/empty/address miss')
    need([r.rd(u,g.rxd+i) for i in (0,4)] == [headword,phaseword], 'Reader rewrote input indication')

    # The counterfactual is one no-memory branch; restore context before the real edge.
    sp = u.reg_read(r.R[2])
    ctx = u.context_save()
    u.reg_write(r.R[10],1-ret)
    flipped = step_branch(u,r,code,RESUME)
    u.context_restore(ctx)
    actual = step_branch(u,r,code,RESUME)
    need(actual['next'] == hx(POLL if hit else DELAY) and flipped['next'] == hx(DELAY if hit else POLL),
         'Return-value-only control did not invert the decision')
    post = dict(native=actual, a0_only=flipped,
                poll=poll(g,r,code,POLL,9,RUN_CELL) if hit else None,
                backoff=backoff(g,r,code,full_backoff) if not hit else None)
    need(cells() == unchanged and u.reg_read(r.R[2]) == sp, 'Caller changed protected cells or stack base')
    return dict(entry=entry, protected_unchanged=unchanged, ret=ret, frame_sp=hx(sp), stats_ptr=hx(stats),
                input=inputs, descriptor=list(map(hx,(headword,phaseword))), before=before, after=after, stats_delta=deltas,
                acks=[[hx(pc),hx(r.PORT+off),hx(v)] for pc,off,v in g.chip],
                enqueue=[[hx(pc),args] for pc,args in g.in_calls], cache=list(map(hx,g.cache_ops)),
                crossings=[[hx(pc),n,hx(ra),hx(a0)] for pc,n,ra,a0 in g.crossings],
                phase_test=g.phase_edge, post=post)


def published(root):
    root = Path(root).resolve()
    ck = root/'research/checkpoints'
    dirs = [ck/n for n in ('2026-12-04-rx-reader','2026-12-04-rx-staging-ingress','2026-12-04-npu-api-workers')]
    dirs += [root/n for n in ('tools','tests','tests/npu','.local/npu-reset/python-lib')]
    sys.path[:0] = list(map(str,dirs))
    import reader_build
    import rx_native
    with tempfile.TemporaryDirectory(prefix='reader-caller-') as td:
        (selected, _, _), _proof = reader_build.published(Path(td))
    # Same selected-pair binding as reader_guest.Reader (s10:14-25).
    pin = json.loads((dirs[1]/'PAIR.json').read_text())['build']['selected']
    code, data = selected
    need(sha256(code).hexdigest() == pin['code'] and sha256(data).hexdigest() == pin['published_data'],
         'Selected loader CODE/DATA differs from its ingress pin')
    return code, data, rx_native


def analyse(code, data, r, site_filter=None, extract_only=False, full_backoff=False):
    site, = references(code)
    reader_guard(code)
    need(site_filter in (None, site.link), '--site must name '+hx(site.link))
    desc = site.describe(code)
    span = code[WORKER-CODE:TEXT_END-CODE]
    info = dict(code_sha256=sha256(code).hexdigest(), data_sha256=sha256(data).hexdigest(),
                code_bytes=len(code), data_bytes=len(data), scan=[hx(WORKER),hx(TEXT_END)],
                worker_text=span.hex(), worker_text_sha256=sha256(span).hexdigest(),
                reader=hx(READER), reader_phase=row(code, PHASE_TEST), reader_ret=row(code, RET),
                physical=False, admission_attempted=False, scheduler_executed=False, irq_injected=False,
                candidates=[desc], verified=[], rejected=[])
    checked = insn(code, START_POLL)[1] == 4
    info['checked_gate_detours'] = {hx(a):hx(b) for a,b in SELECTED_GATES.items()} if checked else {}
    if extract_only:
        return info
    need(r.CODE == CODE and r.DATA == DATA and r.PRODUCE == READER and 0 < len(data) <= 65536,
         'Wrong fixture address space or DATA length')
    if checked:
        # The shipping image has JALs where stock used a load/branch pair.
        # Never reconstruct those old instructions in the selected guest.
        from poll_contract import trial
        values=[trial((code,data),mode) for mode in ('phase-miss','zero-count','address-miss','packet')]
        info['verified'].append(dict(site=desc,selected_cases=values,
            decision='zero -> selected outer gate; nonzero -> full backoff then selected retry gate'))
        return info
    cases = {}
    for mode in CASES:
        try:
            cases[mode] = exercise(r,code,data,site,mode,full_backoff)
        except (ValueError, AssertionError, r.UcError) as exc:
            info['rejected'].append(dict(site=hx(site.link), fixture=mode, why=str(exc)))
            return info
    miss, consumed = [cases[k]['post']['native'] for k in ('stale','empty')]
    info['verified'].append(dict(site=desc, cases=cases,
        decision=dict(pc=hx(RESUME), bytes=miss['bytes'], miss=miss, consumed=consumed,
                      miss_next=miss['next'], consumed_next=consumed['next'])))
    return info


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--repo',type=Path,required=True,help='offline checkpoint repository')
    ap.add_argument('--site',type=lambda x:int(x,0),help='assert the supported site, 0x8400cd8e')
    ap.add_argument('--extract-only',action='store_true')
    ap.add_argument('--full-backoff',action='store_true',help='execute the bounded 10,000-count miss delay')
    args = ap.parse_args()
    result = analyse(*published(args.repo),site_filter=args.site,extract_only=args.extract_only,
                     full_backoff=args.full_backoff)
    print(json.dumps(result,indent=2,sort_keys=True))
    return 0 if (result['candidates'] if args.extract_only else result['verified']) else 1


if __name__ == '__main__':
    sys.exit(main())
