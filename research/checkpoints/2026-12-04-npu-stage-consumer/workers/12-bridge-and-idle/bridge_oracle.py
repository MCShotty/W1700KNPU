"""Pure oracles for the core-3 staging cutpoint. Addresses transcribed from s1/s3/s4."""
from struct import unpack_from

CODE = 0x84000000
BOOT, START_GATE, POLL, OUTER_GATE = 0x8400e3fc, 0x8400e440, 0x8400e4cc, 0x8400e4d4
FEATURE, SITE, ENTRY = 0x8400e514, 0x8400e51e, 0x84054b00
TAIL, NATIVE_WORK, IDLE = 0x8400e636, 0x8400e5fa, 0x8400e600
SCHED, FREE = 0x8400f8be, 0x84004d0e
PRIMARY = {0x8400e4e0: 0x8400f638, 0x8400e4ea: 0x8400f638,
           0x8400e500: 0x8400a3f6, 0x8400e510: 0x8400a3f6}
FEATURE_CELL = 0x3e90472c
FIFO, CURSOR, BUDGET, POOL, STATS = 0x3e904594, 0x3e902a7a, 0x3e9021f0, 0x3e90396c, 0x3e901f18
# s1, s3, s4, s5, s7, s8, s10 from e490/e498..e4bc (not from the decompiler).
LIVE = {9: 0x3fffffff, 19: 0x40000000, 20: FIFO, 21: FEATURE_CELL,
        23: 0x2000, 24: POOL, 26: STATS}
SHARED = (2, 3, 4, *LIVE)             # sp, gp, tp, persistent worker s-registers
SAVED = (1, 2, 3, 4, 8, 9, *range(18, 28))  # bridge's own ABI, including saved entry ra
SCRATCH = ((0x00, 4), (0x1c, 4), (0x38, 4), (0x3c, 4))
TICK_OFF, WORK_OFF, FRAME = 0x2f, 0x30, 0x80


def need(ok, message):
    if not ok:
        raise AssertionError(message)


def jump(pc, raw, rd=0):
    """Decode a real JAL, rejecting other opcodes and the wrong link register."""
    w = int.from_bytes(raw, 'little')
    need(len(raw) == 4 and w & 0xfff == (rd << 7) | 0x6f, f'Not JAL x{rd} at {pc:#x}')
    offset = ((w >> 31) << 20) | ((w >> 21 & 1023) << 1) | ((w >> 20 & 1) << 11) | (w & 0xff000)
    return (pc + offset - ((offset >> 20) << 21)) & 0xffffffff


def gate_path(site, target):
    if site == START_GATE:
        return [*range(BOOT, 0x8400e41c, 2), 0x8400e41e, 0x8400e422, 0x8400e426,
                0x8400e42a, 0x8400e42e, 0x8400e430, site, target]
    need(site == OUTER_GATE, 'Not a core-3 gate')
    return [POLL, 0x8400e4d0, site, target]


def metadata_addr(pool, bid):
    return ((pool & 0x3fffffff) | 0x40000000) + (bid << 11)


def scheduler_words(pool, item, metadata):
    bid, total, segment, flags = unpack_from('<IHHB', item)
    src = (((pool + (bid << 11)) & 0x3fffffff) | 0x80000000) + 0x80
    return (src, total, 0, 0, 0, flags >> 2, segment, (flags >> 1) & 1, metadata)


def after_work_load(tail, work):
    need(tail in (TAIL, NATIVE_WORK), 'Unknown work load')
    path = [tail, tail + 2]
    if work == 0:
        if tail == TAIL:
            path.append(0x8400e63c)
        path += [IDLE, 0x8400e602, 0x8400e604, 0x8400e606, 0x8400e60a]
        path += [0x8400e60c, 0x8400e610, 0x8400e612, 0x8400e616, 0x8400e61a,
                 0x8400e61c, 0x8400e61e, 0x8400e620, 0x8400e622] * 10
        path += [0x8400e626]
    return path + [POLL]


def idle_stores(work, tick):
    if work:
        return []
    return [(IDLE, WORK_OFF, 4, 0)] + [event for i in range(1, 11) for event in
            ((0x8400e616, TICK_OFF, 1, (tick + i) & 255), (0x8400e61e, WORK_OFF, 4, i))]


def check_trace(t, *, feature, work, tick, new, args, ids):
    active = feature == 1
    native_owned = active and bool(args) and not new
    tail = NATIVE_WORK if native_owned else TAIL
    need(t['prefix'] == [FEATURE, 0x8400e518, 0x8400e51a, SITE if active else TAIL] and
         t['feature_reads'] == [(FEATURE, FEATURE_CELL, 1, feature)] and t['loaded'] == feature,
         'Did not observe the real feature byte load and equality-to-one branch')
    marks = [] if not active else (['site', 'bridge', 'consume'] if new else ['site'])
    need(t['marks'] == marks and (active or not t['stage_access']), 'Wrong staging/feature-skip path')
    need(t['path'] == after_work_load(tail, work), 'Wrong continuation or idle/outer order')
    start, boundary, poll = [t[k] for k in ('start', 'tail', 'poll')]
    sp = start[0][2]
    need(sp % 16 == 0 and t['work_reads'] == [(tail, sp + WORK_OFF, 4, work)],
         'Continuation did not load the original 32-bit work word')
    need(t['stores'] == idle_stores(work, tick), 'Wrong retired idle stores (including byte tick)')
    need(all(native_owned and w in SCRATCH for w in t['frame_writes']), 'Unexpected worker-frame write')
    need(len(start[1]) == FRAME and start[1][TICK_OFF] == tick and
         unpack_from('<I', start[1], WORK_OFF)[0] == work, 'Wrong isolated frame')
    for idx in SHARED:
        want = LIVE.get(idx, start[0][idx])
        need(all(at[0][idx] == want for at in (start, boundary, poll)), f'Live x{idx} changed')
    dead = {i for off, n in SCRATCH for i in range(off, off + n)} if native_owned else set()
    need(len(boundary[1]) == FRAME and all(start[1][i] == boundary[1][i]
         for i in range(FRAME) if i not in dead), 'Caller frame changed before work/idle')
    end_frame = bytearray(boundary[1])
    for _, off, n, value in idle_stores(work, tick):
        end_frame[off:off+n] = value.to_bytes(n, 'little')
    need(poll[1] == end_frame, 'Caller frame differs at outer poll')

    if new and active:
        need(len(t['entry']) == len(t['consume']) == 1, 'Missing unique bridge/ABI crossing')
        entry, via = t['entry'][0]
        need(via == (SITE, 4) and entry[1] == start[1] and
             all(entry[0][i] == start[0][i] for i in SAVED), 'Interior JAL changed caller state')
        csp, link, saved_ra, next_pc = t['consume'][0]
        need(csp == sp - 16 and saved_ra == start[0][1] and link == next_pc and
             t['c_returns'] == [(link, csp)], 'Unbalanced or mislinked RV32 bridge call')
        need(all(at[0][i] == start[0][i] for at in (boundary, poll) for i in SAVED),
             'Bridge failed to restore preserved registers/entry ra')
    else:
        need(not (t['entry'] or t['consume'] or t['c_returns']), 'Unexpected bridge crossing')

    calls = t['calls']
    expected = args if active else []
    need(len(calls) == len(expected) and t['frees'] == (ids if active else []),
         'Wrong native call or free sequence')
    for (words, call_sp, link, result), want in zip(calls, expected):
        need(result is not None, 'Unreturned scheduler call: inconclusive')
        need(call_sp % 16 == 0 and (call_sp < sp if new else (call_sp, link) == (sp, 0x8400e6fe)) and
             words == want and result == 0, 'Wrong scheduler ABI or unexpected completed return')
