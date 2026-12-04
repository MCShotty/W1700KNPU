"""Pure RV32 cold-prefix contract and deterministic callback fixtures (s1, s2)."""
from dataclasses import dataclass
from itertools import zip_longest

U32 = 0xFFFFFFFF
PAGE = 4096
CODE = 0x84000000
ENTRY, DETOUR, JOIN, GATE = 0x8400E330, 0x8400E336, 0x8400E37A, 0x84047000
BODY, CEILING = 0x84055600, 0x84056000
BASE, TX0, TX1, START = 0x3E9030FC, 0x3E9021EC, 0x3E90459C, 0x3E904708
DATA_WORDS = (BASE, TX0, TX1, START)
STACK = 0x22000000
TOP = STACK + 2 * PAGE
FRAME = TOP - 16
RETURN_PAD = TOP + PAGE                   # separate fixture RX page, not a firmware hook address
CALLER = TOP + 2 * PAGE                   # never reached or mapped by this test
FILL = 0xCC
RET = bytes.fromhex('67800000')           # jalr x0, 0(ra)
PROLOGUE = bytes.fromhex('411106c622c4')   # c.addi sp,-16; c.swsp ra,12(sp); c.swsp s0,8(sp)
PROLOGUE_PCS = (ENTRY, ENTRY + 2, ENTRY + 4)
SAVED = (3, 4, 8, 9, *range(18, 28))     # gp, tp, and s0-s11
VOLATILE = (5, 6, 7, *range(10, 18), 28, 29, 30, 31)
SERVICES = {
    0x8400D1A0: 'first', 0x8400D1D4: 'second', 0x8400FAB2: 'lookup',
    0x840048F4: 'diag', 0x8400A3BC: 'primary_init', 0x8400981C: 'aux_init',
    0x84009FC8: 'rx_init',
}
NATIVE_CALLS = {CODE + off: svc for off, svc in (
    (0xE336, 'first'), (0xE342, 'second'), (0xE34C, 'lookup'),
    (0xE360, 'lookup'), (0xE3C0, 'lookup'), (0xE3B6, 'diag'),
    (0xE3E0, 'diag'), (0xE36E, 'primary_init'), (0xE372, 'aux_init'), (0xE376, 'rx_init'),
)}


def native_widths():
    # Only the two prefix spans from s2. In particular no e37e -> epilogue
    # and no post-gate diagnostic are authorized, even in the zero cases.
    for offsets in (
        (0xE330, 0xE332, 0xE334, 0xE336, 0xE33A, 0xE33E, 0xE342, 0xE346, 0xE348,
         0xE34A, 0xE34C, 0xE350, 0xE354, 0xE358, 0xE35A, 0xE35C, 0xE35E, 0xE360,
         0xE364, 0xE368, 0xE36C, 0xE36E, 0xE372, 0xE376, 0xE37A, 0xE37E),
        (0xE3A4, 0xE3A6, 0xE3AA, 0xE3AE, 0xE3B2, 0xE3B6, 0xE3BA, 0xE3BC,
         0xE3BE, 0xE3C0, 0xE3C4, 0xE3C8, 0xE3CC, 0xE3CE, 0xE3D0, 0xE3D4,
         0xE3D8, 0xE3DC, 0xE3E0, 0xE3E4, 0xE3E6),
    ):
        yield from ((CODE + a, b - a) for a, b in zip(offsets, offsets[1:]))


NATIVE_WIDTHS = dict(native_widths())
NATIVE_DATA = {CODE + off: (op, addr) for off, op, addr in (
    (0xE346, 'r', BASE), (0xE354, 'w', TX0), (0xE35A, 'r', BASE),
    (0xE368, 'w', TX1), (0xE3BA, 'r', BASE), (0xE3C8, 'w', TX1),
)}


class PrefixError(ValueError):
    pass


def need(ok, message):
    if not ok:
        raise PrefixError(message)


def auipc_addi(pc, hi, lo):
    return (pc + (hi << 12) + lo) & U32


FMT0 = auipc_addi(0x8400E3AE, 0xF, -0x692)
FMT1 = auipc_addi(0x8400E3D8, 0xF, -0x68C)
FUNCTION = auipc_addi(0x8400E3A6, 0xE, -0x36)


def word(n):
    return (n & U32).to_bytes(4, 'little')


def signed(n, bits):
    high = 1 << (bits - 1)
    return (n ^ high) - high


def width(head):
    need(len(head) >= 2, 'short instruction halfword')
    need(head[0] & 31 != 31, 'unsupported >32-bit instruction')
    return 4 if head[0] & 3 == 3 else 2


def jump(pc, raw, regs=None):
    """Return (rd, target) for JAL/JALR and RV32C equivalents; use *pre*-instruction regs."""
    w = int.from_bytes(raw, 'little')
    if len(raw) == 4 and w & 0x7F == 0x6F:
        imm = ((w >> 31) << 20) | ((w >> 21 & 0x3FF) << 1) | ((w >> 20 & 1) << 11) | (w & 0xFF000)
        return (w >> 7 & 31, (pc + signed(imm, 21)) & U32)
    if len(raw) == 4 and w & 0x707F == 0x67 and regs is not None:
        return (w >> 7 & 31, (regs[w >> 15 & 31] + signed(w >> 20, 12)) & (U32 - 1))
    if len(raw) == 2 and w & 0xE003 in (0x2001, 0xA001):
        imm = (((w >> 12 & 1) << 11) | ((w >> 11 & 1) << 4) | ((w >> 9 & 3) << 8)
               | ((w >> 8 & 1) << 10) | ((w >> 7 & 1) << 6) | ((w >> 6 & 1) << 7)
               | ((w >> 3 & 7) << 1) | ((w >> 2 & 1) << 5))
        return (int(w & 0xE003 == 0x2001), (pc + signed(imm, 12)) & U32)
    if len(raw) == 2 and w & 0xE07F == 0x8002 and w >> 7 & 31 and regs is not None:
        return (w >> 12 & 1, regs[w >> 7 & 31] & (U32 - 1))
    return None


@dataclass(frozen=True)
class ABI:
    sp: int
    ra: int
    saved: tuple


def abi(regs):
    return ABI(regs[2], regs[1], tuple(regs[i] for i in SAVED))


def initial_regs(case):
    regs = [0, *(0x51A00000 + case.index * 0x100 + i for i in range(1, 32))]
    regs[1:3] = [CALLER + 4 * case.index, TOP]
    return tuple(regs)


def frame_bytes(initial):
    return bytes([FILL]) * 8 + word(initial[8]) + word(initial[1])


def check_join(initial, regs, frame, result):
    need(regs[2] == FRAME and frame == frame_bytes(initial), 'rejoin lost the original 16-byte frame')
    need(regs[8] == BASE, 'rejoin s0 is not the stock lookup-cell address')
    need(all(regs[i] == initial[i] for i in SAVED if i != 8), 'rejoin changed another saved register')
    need(regs[10] == result, 'rejoin did not keep the returned rx_init a0')


def check_gate_edge(raw, before, after, pc):
    need(len(raw) == 4 and jump(JOIN, raw) == (1, GATE) and pc == GATE,
         'not the selected e37a JAL ra -> 84047000 edge')
    need(after[1] == JOIN + 4 and before[:1] == after[:1] and before[2:] == after[2:],
         'selected gate edge changed state other than the expected link')


@dataclass(frozen=True)
class Case:
    name: str
    index: int
    lookup3: int
    lookup4: int
    final_a0: int

    def plan(self):
        # None means a void diagnostic; it still poisons a0 in the fixture.
        out = [('first', 0xF1230101), ('second', 0xF2340202), ('lookup', self.lookup3)]
        if not self.lookup3:
            out.append(('diag', None))
        out.append(('lookup', self.lookup4))
        if not self.lookup4:
            out.append(('diag', None))
        return out + [('primary_init', 0xD3450303), ('aux_init', 0xE4560404), ('rx_init', self.final_a0)]

    def cell(self, completed):
        return 0x3E900800 + self.index * 0x200 + completed * 0x20

    def seeds(self):
        return {BASE: self.cell(0), TX0: 0xABC70001 + self.index, TX1: 0xDEF80001 + self.index}

    def clobber(self, ordinal, result):
        values = {i: 0xDB000000 | self.index << 16 | ordinal << 8 | i for i in VOLATILE}
        if result is not None:
            values[10] = result
        return values

    def final_words(self):
        return {BASE: self.cell(len(self.plan())), TX0: self.lookup3, TX1: self.lookup4}


CASES = {c.name: c for c in (
    Case('both-found', 0, 0x81A00400, 0xC2300800, 0x89213A61),
    Case('tx0-missing', 1, 0, 0xB6700C00, 0x9034DE72),
    Case('tx1-missing', 2, 0xA4501000, 0, 0xA145FB83),
    Case('both-missing', 3, 0, 0, 0xB2562C94),
)}


def timeline(case):
    """Oracle, not a guest driver. Flat order includes guest DATA and host callback writes."""
    events = []
    ordinal = 0

    def call(service, *args):
        nonlocal ordinal
        planned, result = case.plan()[ordinal]
        need(service == planned, 'inconsistent fixture')
        ordinal += 1
        events.extend((('enter', service, *args), ('callback-write', BASE, 4, case.cell(ordinal)),
                       ('return', service, case.clobber(ordinal, result)[10])))

    call('first')
    call('second')
    for selector, addr, value, fmt in ((3, TX0, case.lookup3, FMT0), (4, TX1, case.lookup4, FMT1)):
        cell = case.cell(ordinal)
        events.append(('r', BASE, 4, cell))
        call('lookup', cell, 1, selector)
        events.append(('w', addr, 4, value))
        if not value:
            call('diag', fmt, FUNCTION, 0)
    call('primary_init')
    call('aux_init')
    call('rx_init')
    return tuple(events)


def check_timeline(case, actual):
    for i, (want, got) in enumerate(zip_longest(timeline(case), actual), 1):
        need(want == got, f'event {i}: wanted {want!r}, observed {got!r}')


def check_callback_return(entered, regs, clobbers):
    need(abi(entered) == abi(regs), 'fixture return changed sp, link, or a fixed/saved register')
    need(all(regs[i] == v for i, v in clobbers.items()), 'fixture return did not deliver its volatile register values')
