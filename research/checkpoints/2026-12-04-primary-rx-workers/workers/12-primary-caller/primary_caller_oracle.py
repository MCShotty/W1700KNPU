"""Pure RV32 oracle for the hart-3 caller cut ending just before e514.

PCs and memory widths are transcribed from s7 (caller) and s2 (primary).
A Step is a pre-instruction observation, including at the unexecuted endpoint.
"""
from dataclasses import dataclass

CODE, DATA = 0x84000000, 0x3e900000
BOOT, START_GATE, POLL, OUTER_GATE = 0x8400e3fc, 0x8400e440, 0x8400e4cc, 0x8400e4d4
TX_START, TX0_NEXT, TX1_NEXT = 0x8400e4de, 0x8400e4e4, 0x8400e4ee
TX_ENTRY, PRIMARY_ENTRY, PRIMARY_END = 0x8400f638, 0x8400a3f6, 0x8400a5fa
PRIMARY_RET = 0x8400a516
TX_SITES = (0x8400e4e0, 0x8400e4ea)
PRIMARY_SITES = (0x8400e500, 0x8400e510)
FEATURE_LOADS = (0x8400e4f6, 0x8400e504)
SECONDARY_GATE, STAGE_SITE, STAGE_ENTRY = 0x8400e514, 0x8400e51e, 0x84054b00
FEATURE_CELL = 0x3e90472c
FRAME, WORK, LEAF_FRAME = 0x80, 0x30, 0x50
LIVE = {9: 0x3fffffff, 19: 0x40000000, 20: 0x3e904594, 21: FEATURE_CELL,
        23: 0x2000, 24: 0x3e90396c, 26: 0x3e901f18}
# lane order; addresses formed by the AUIPC/offset pairs, not DATA guesses.
CURSORS = (0x3e902cec, 0x3e902aac)
BASE_CELLS = (0x3e902aa8, 0x3e901f48)
HEAD_PCS = (0x8400a41c, 0x8400a5f2)
BASE_PCS = (0x8400a45a, 0x8400a4ec)
OWNER_PCS = (0x8400a460, 0x8400a4f2)
SLOTS, STRIDE, OWNER = 512, 12, 10
TX_PATHS = ((TX_START, TX_SITES[0], TX_ENTRY),
            (TX0_NEXT, 0x8400e4e6, 0x8400e4e8, TX_SITES[1], TX_ENTRY))
SAVED = (1, 8, 9, *range(18, 28))  # restore order
OFFSETS = dict(zip(SAVED, range(0x4c, 0x1b, -4), strict=True))
PUSH_ORDER = (25, *SAVED[:10], 26, 27)
PRESERVED = (2, 3, 4, *SAVED[1:])


class Mismatch(ValueError):
    pass


def need(ok, msg):
    if not ok:
        raise Mismatch(msg)


@dataclass(frozen=True)
class Step:
    pc: int
    raw: bytes
    x: tuple  # x0..x31
    work: int  # fixed caller's [sp at cut entry + 0x30], even inside a callee


@dataclass(frozen=True)
class Access:
    pc: int
    op: str  # r or w
    addr: int
    width: int
    value: int


@dataclass(frozen=True)
class Trace:
    steps: tuple
    mem: tuple
    before_frame: bytes
    after_frame: bytes


@dataclass(frozen=True)
class Ring:
    base: int
    head: int
    flags: int

    def __post_init__(self):
        need(0 <= self.base <= 2**32 - SLOTS * STRIDE and self.base % 4 == 0 and
             0 <= self.head < SLOTS and 0 <= self.flags <= 0xff and not self.flags & 1,
             'Not an aligned, unowned primary head in a 512-entry ring')

    @property
    def owner_byte(self):
        return self.base + STRIDE * self.head + OWNER


def sext(value, bits):
    return value - ((value >> (bits - 1)) << bits)


def jal(pc, raw, rd):
    w = int.from_bytes(raw, 'little')
    need(len(raw) == 4 and (w & 0xfff) == ((rd << 7) | 0x6f), f'Not JAL x{rd} at {pc:#x}')
    imm = ((w >> 31) << 20) | ((w >> 21 & 0x3ff) << 1) | ((w >> 20 & 1) << 11) | (w & 0xff000)
    return (pc + sext(imm, 21)) & 0xffffffff


def feature_bne(pc, raw):
    w = int.from_bytes(raw, 'little')
    need(len(raw) == 4 and (w & 0x01fff07f) == 0x00f71063, f'Not BNE a4,a5 at {pc:#x}')
    imm = ((w >> 31) << 12) | ((w >> 7 & 1) << 11) | ((w >> 25 & 0x3f) << 5) | ((w >> 8 & 15) << 1)
    return (pc + sext(imm, 13)) & 0xffffffff


def text(code, start, stop):
    need(CODE <= start < stop <= CODE + len(code), f'Missing CODE span at {start:#x}')
    return code[start - CODE:stop - CODE]


def check_sites(code):
    for sites, target in ((TX_SITES, TX_ENTRY), (PRIMARY_SITES, PRIMARY_ENTRY)):
        for lane, pc in enumerate(sites):
            need(text(code, pc - 2, pc) == bytes([1 + 4 * lane, 0x45]), f'Wrong C.LI a0 at {pc-2:#x}'
                 ) if sites == PRIMARY_SITES or lane == 0 else None
            # The second TX sets a0 two instructions earlier, before saving the first result.
            if sites == TX_SITES and lane == 1:
                need(text(code, pc - 4, pc - 2) == b'\x05\x45', 'Wrong second TX C.LI a0')
            need(jal(pc, text(code, pc, pc + 4), 1) == target, f'Wrong JAL target at {pc:#x}')
    for load, branch, skip in zip((*FEATURE_LOADS, SECONDARY_GATE),
                                  (0x8400e4fa, 0x8400e50a, 0x8400e51a),
                                  (0x8400e504, SECONDARY_GATE, 0x8400e636), strict=True):
        need(text(code, load, load + 4) == b'\x83\xc7\x0a\x00', f'Not LBU a5,0(s5) at {load:#x}')
        need(feature_bne(branch, text(code, branch, branch + 4)) == skip, 'Wrong feature skip')
    for pc in (0x8400e4f0, 0x8400e508, 0x8400e518):
        need(text(code, pc, pc + 2) == b'\x05\x47', f'Wrong C.LI a4,1 at {pc:#x}')
    need(text(code, PRIMARY_RET, PRIMARY_RET + 2) == b'\x82\x80', 'Missing native C.JR ra')


def gate_path(site, target):
    if site == START_GATE:
        return (*range(BOOT, 0x8400e41c, 2), 0x8400e41e, 0x8400e422,
                0x8400e426, 0x8400e42a, 0x8400e42e, 0x8400e430, site, target)
    need(site == OUTER_GATE, 'Unknown gate')
    return (POLL, 0x8400e4d0, site, target)


def empty_path(lane):
    need(lane in (0, 1), 'Not a native caller lane')
    prologue = (*range(PRIMARY_ENTRY, 0x8400a414, 2), 0x8400a414)
    select = ((0x8400a418, 0x8400a41c, 0x8400a420),
              (0x8400a5ee, 0x8400a5f2, 0x8400a5f6, 0x8400a5f8))[lane]
    setup = (0x8400a422, 0x8400a426, 0x8400a42a, 0x8400a42e, 0x8400a432,
             0x8400a436, 0x8400a43a, 0x8400a43c, 0x8400a440, 0x8400a444,
             0x8400a448, 0x8400a44c, 0x8400a450, 0x8400a454, 0x8400a458,
             0x8400a4e0, 0x8400a4e4, 0x8400a4e6, 0x8400a4e8)
    owner = ((0x8400a45a, 0x8400a45e, 0x8400a460, 0x8400a464, 0x8400a466),
             (0x8400a4ec, 0x8400a4f0, 0x8400a4f2, 0x8400a4f6, 0x8400a4f8))[lane]
    return (*prologue, *select, *setup, *owner, *range(0x8400a4fa, 0x8400a518, 2))


def caller_path(feature):
    path = [TX1_NEXT, 0x8400e4f0, 0x8400e4f2, 0x8400e4f4, FEATURE_LOADS[0], 0x8400e4fa]
    if feature == 1:
        path += [0x8400e4fe, PRIMARY_SITES[0], *empty_path(0)]
    path += [FEATURE_LOADS[1], 0x8400e508, 0x8400e50a]
    if feature == 1:
        path += [0x8400e50e, PRIMARY_SITES[1], *empty_path(1)]
    return (*path, SECONDARY_GATE)


def check_path(steps, expected):
    need(tuple(s.pc for s in steps) == expected, 'Incorrect native instruction path or boundary')


def check_frame(t, work):
    need(len(t.before_frame) == FRAME and t.after_frame ==
         t.before_frame[:WORK] + work.to_bytes(4, 'little') + t.before_frame[WORK+4:],
         'Caller-frame clobber outside the 32-bit work word')


def check_link(site, entry, target, lane):
    need(site.x[10] == lane and site.x[2] % 16 == 0 and
         jal(site.pc, site.raw, 1) == target and entry.pc == target and
         entry.x == (site.x[0], site.pc + 4, *site.x[2:]),
         f'Wrong lane, alignment or architectural JAL edge from {site.pc:#x}')


def check_tx(t, lane, seed0):
    """Only a TX entry arrival. Never counts as a body execution or return."""
    check_path(t.steps, TX_PATHS[lane])
    start, (site, entry) = t.steps[0], t.steps[-2:]
    check_link(site, entry, TX_ENTRY, lane)
    expected = ()
    work = start.work
    if lane == 1:
        need(start.x[10] == seed0 and site.x[15] == seed0, 'Missing seeded TX0 result in a5')
        work = seed0
        expected = (Access(0x8400e4e8, 'w', start.x[2] + WORK, 4, seed0),)
    need(t.mem == expected and site.work == entry.work == work, 'Wrong ordinary TX call glue')
    check_frame(t, work)


def head_reads(lane, ring):
    return (Access(HEAD_PCS[lane], 'r', CURSORS[lane], 2, ring.head),
            Access(BASE_PCS[lane], 'r', BASE_CELLS[lane], 4, ring.base),
            Access(OWNER_PCS[lane], 'r', ring.owner_byte, 1, ring.flags))


def empty_call(span, lane, ring):
    """Check a real caller->leaf->caller crossing; return the exact expected memory events."""
    pc = PRIMARY_SITES[lane]
    check_path(span, (pc, *empty_path(lane), pc + 4))
    site, entry, ret, resume = span[0], span[1], span[-2], span[-1]
    check_link(site, entry, PRIMARY_ENTRY, lane)
    need(ret.raw == b'\x82\x80' and ret.x[1] == resume.x[1] == pc + 4 and ret.x == resume.x,
         'No voluntary native C.JR ra to the call-site continuation')
    need(all(resume.x[i] == site.x[i] for i in PRESERVED), 'Primary did not restore preserved state')
    check = next(s for s in span if s.pc == 0x8400a4e0)
    need((check.x[2], check.x[9], check.x[18], check.x[24], check.x[25]) ==
         (site.x[2] - LEAF_FRAME, ring.head, 1 - lane, 0x100, lane), 'Wrong lane/head/budget setup')
    base = site.x[2] - LEAF_FRAME
    pushes = tuple(Access(0x8400a3f8 + 2*j, 'w', base + OFFSETS[i], 4, entry.x[i])
                   for j, i in enumerate(PUSH_ORDER))
    pops = tuple(Access(0x8400a4fa + 2*j, 'r', base + OFFSETS[i], 4, entry.x[i])
                 for j, i in enumerate(SAVED))
    return (*pushes, *head_reads(lane, ring), *pops)


def check_caller(t, feature, seed0, seed1, rings):
    check_path(t.steps, caller_path(feature))
    # Caller instructions are unique; each primary body is checked as its own span.
    indices = {s.pc: i for i, s in enumerate(t.steps) if TX1_NEXT <= s.pc <= SECONDARY_GATE}
    at = lambda pc: t.steps[indices[pc]]
    start = t.steps[0]
    sp = start.x[2]
    work = seed0 | seed1
    need(sp % 16 == 0 and start.work == seed0 and start.x[10] == seed1, 'Wrong isolated TX inputs')
    need(all(start.x[i] == v for i, v in LIVE.items()), 'Wrong caller live-ins')
    need(all(s.x[i] == start.x[i] for j in indices.values() for s in (t.steps[j],)
             for i in PRESERVED), 'Caller live/preserved registers changed')
    need(at(0x8400e4f0).x[15] == seed0 and
         at(0x8400e4f2).x[10] == seed1 and at(0x8400e4f2).x[15] == seed0 and
         at(0x8400e4f4).x[10] == work, 'Missing actual LWSP/OR work calculation')
    need(all(s.work == work for s in t.steps[indices[FEATURE_LOADS[0]]:]),
         'Work word did not retire or was clobbered by a primary call')
    check_frame(t, work)
    mem = [Access(TX1_NEXT, 'r', sp+WORK, 4, seed0), Access(0x8400e4f4, 'w', sp+WORK, 4, work)]
    for lane, load in enumerate(FEATURE_LOADS):
        branch = (0x8400e4fa, 0x8400e50a)[lane]
        need(at(branch).x[14:16] == (1, feature), 'Branch did not compare the loaded byte with one')
        mem.append(Access(load, 'r', FEATURE_CELL, 1, feature))
        if feature == 1:
            site = PRIMARY_SITES[lane]
            mem.extend(empty_call(t.steps[indices[site]:indices[site+4]+1], lane, rings[lane]))
    need(t.mem == tuple(mem), 'Wrong memory sequence: work, two fresh LBU reads, and only empty-head/stack accesses')
    return work
