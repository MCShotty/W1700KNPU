"""Fail-closed generated-text audit for the two cold-prefix functions.

An abstract interpreter, not a simulator. Both arms of branches are explored.
Native calls are opaque ABI calls. No project builder or disassembler is used.
"""
from collections import deque
from typing import NamedTuple

ENTRY, REJOIN, STOCK, GATE = 0x84055600, 0x8400e37a, 0x8400f832, 0x84047000
HELPERS = dict(w17_first=0x8400d1a0, w17_second=0x8400d1d4,
               w17_lookup=0x8400fab2, w17_primary_init=0x8400a3bc,
               w17_aux_init=0x8400981c, w17_rx_init=0x84009fc8, w17_diag=0x840048f4)
BASE_CELL = 0x3e9030fc
PREFIX_WORDS = frozenset((0x3e9021ec, 0x3e90459c))
MASK = 0xffffffff
ABI = (3, 4, 8, 9, *range(18, 28))  # gp/tp and callee-saved registers
VOLATILE = (1, 5, 6, 7, *range(10, 18), *range(28, 32))
FINAL = ('rx_init result',)
MAX_STACK = 4096
MAX_STATES = 10000


class Refused(ValueError):
    """Not established by this checker (including unsupported code shapes)."""


def need(ok, reason):
    if not ok:
        raise Refused(reason)


def signed(x, bits):
    sign = 1 << (bits - 1)
    return (x ^ sign) - sign


def joffset(w):
    return signed(((w >> 31) << 20) | (w & 0xff000) |
                  ((w >> 9) & 0x800) | ((w >> 20) & 0x7fe), 21)


def jal_target(raw, pc, rd):
    w = int.from_bytes(raw, 'little')
    if len(raw) == 4 and w & 0xfff == 0x6f | (rd << 7):
        return (pc + joffset(w)) & MASK
    return None


def parcels(body, base, rvc):
    out, i = {}, 0
    while i < len(body):
        low = body[i] & 31
        size = 4 if low & 3 == 3 else 2
        need(low != 31 and i + size <= len(body), f'ELF: split/long parcel at {base + i:#x}')
        need(size == 4 or rvc, f'ELF: halfword without RVC flag at {base + i:#x}')
        out[base + i] = size, int.from_bytes(body[i:i+size], 'little')
        i += size
    return out


class Op(NamedTuple):
    name: str
    rd: int = 0
    rs: int = 0
    rt: int = -1  # nonnegative for register operand, otherwise imm
    imm: int = 0
    width: int = 0  # load/store access width


def decode32(w):
    op, rd, f, rs, rt, f7 = w & 127, (w >> 7) & 31, (w >> 12) & 7, (w >> 15) & 31, (w >> 20) & 31, w >> 25
    imm = signed(w >> 20, 12)
    if op == 0x6f:
        return Op('jal', rd, imm=joffset(w))
    if op == 0x67 and f == 0:
        return Op('jalr', rd, rs, imm=imm)
    if op == 0x63 and f in (0, 1, 4, 5, 6, 7):
        v = ((w >> 31) << 12) | ((w & 0x80) << 4) | ((w >> 20) & 0x7e0) | ((w >> 7) & 0x1e)
        return Op('branch', imm=signed(v, 13))
    if op in (0x37, 0x17):
        return Op('lui' if op == 0x37 else 'auipc', rd, imm=w & 0xfffff000)
    if op == 0x03 and f in (0, 1, 2, 4, 5):
        return Op('load', rd, rs, imm=imm, width=1 << (f & 3))
    if op == 0x23 and f < 3:
        return Op('store', rs=rs, rt=rt, imm=signed((f7 << 5) | rd, 12), width=1 << f)
    alu = ('add', 'sll', 'slt', 'sltu', 'xor', 'srl', 'or', 'and')
    if op == 0x13:
        if f not in (1, 5):
            return Op(alu[f], rd, rs, imm=imm)
        if f7 == 0 or (f == 5 and f7 == 0x20):
            return Op('sra' if f7 else alu[f], rd, rs, imm=rt)
    if op == 0x33:
        if f7 == 0:
            return Op(alu[f], rd, rs, rt)
        if f7 == 0x20 and f in (0, 5):
            return Op('sub' if f == 0 else 'sra', rd, rs, rt)
        if f7 == 1:  # M arithmetic has no memory/transfer effects; forget the result
            return Op('unknown_result', rd)
    return None  # including all CSR, privileged, exception, AMO, FP, custom encodings


def decode16(h):
    q, f, r, t, hi = h & 3, h >> 13, (h >> 7) & 31, (h >> 2) & 31, (h >> 12) & 1
    a, b = 8 + (r & 7), 8 + (t & 7)
    ci = signed((hi << 5) | t, 6)
    if q == 0:
        if f == 0:  # C.ADDI4SPN (zero is reserved)
            v = (((h >> 7) & 15) << 6) | (((h >> 11) & 3) << 4) | ((h & 32) >> 2) | ((h & 64) >> 4)
            return Op('add', b, 2, imm=v) if v else None
        if f in (2, 6):  # C.LW/SW
            v = ((h >> 7) & 0x38) | ((h >> 4) & 4) | ((h << 1) & 0x40)
            return Op('load', b, a, imm=v, width=4) if f == 2 else Op('store', rs=a, rt=b, imm=v, width=4)
    if q == 1:
        if f in (0, 2):  # C.ADDI/NOP, C.LI
            return Op('add', r, r if f == 0 else 0, imm=ci)
        if f in (1, 5):  # RV32 C.JAL, C.J
            v = ((h & 0x1000) >> 1) | ((h & 0x0800) >> 7) | ((h & 0x0600) >> 1) | ((h & 0x0100) << 2)
            v |= ((h & 0x0080) >> 1) | ((h & 0x0040) << 1) | ((h & 0x0038) >> 2) | ((h & 4) << 3)
            return Op('jal', int(f == 1), imm=signed(v, 12))
        if f == 3:
            if r == 2:  # C.ADDI16SP
                v = (hi << 9) | ((h & 0x40) >> 2) | ((h & 0x20) << 1) | ((h & 0x18) << 4) | ((h & 4) << 3)
                return Op('add', 2, 2, imm=signed(v, 10)) if v else None
            return Op('lui', r, imm=ci << 12) if r and ci else None
        if f == 4:
            mode = (h >> 10) & 3
            if mode == 2:
                return Op('and', a, a, imm=ci)
            if hi == 0:  # exclude RV64/reserved encodings
                if mode == 3:
                    return Op(('sub', 'xor', 'or', 'and')[(h >> 5) & 3], a, a, b)
                return Op(('srl', 'sra')[mode], a, a, imm=t)
        if f in (6, 7):
            v = ((h & 0x1000) >> 4) | ((h & 0xc00) >> 7) | ((h & 0x60) << 1) | ((h & 0x18) >> 2) | ((h & 4) << 3)
            return Op('branch', imm=signed(v, 9))
    if q == 2:
        if f == 0 and hi == 0:
            return Op('sll', r, r, imm=t)
        if f == 2 and r:  # C.LWSP
            v = (hi << 5) | ((h >> 2) & 0x1c) | ((h & 12) << 4)
            return Op('load', r, 2, imm=v, width=4)
        if f == 4:
            if t:  # C.MV / C.ADD (rd=x0 is a hint)
                return Op('add', r, r if hi else 0, t)
            if r:  # C.JR / C.JALR; do not admit C.EBREAK
                return Op('jalr', hi, r)
        if f == 6:  # C.SWSP
            v = ((h >> 7) & 0x3c) | ((h >> 1) & 0xc0)
            return Op('store', rs=2, rt=t, imm=v, width=4)
    return None


class Frame(NamedTuple):
    offset: int  # relative to SP on entry to the bridge (after native prologue)


def plus(a, b):
    if b == 0:
        return a
    if a == 0:
        return b
    if isinstance(a, Frame) and type(b) is int:
        return Frame(a.offset + signed(b & MASK, 32))
    if type(a) is int and isinstance(b, Frame):
        return plus(b, a)
    if type(a) is int and type(b) is int:
        return (a + b) & MASK
    return None


def arithmetic(op, a, b):
    if op == 'add':
        return plus(a, b)
    if op == 'sub' and type(b) is int:
        return plus(a, (-b) & MASK)
    if op in ('or', 'xor') and (a == 0 or b == 0):
        return b if a == 0 else a
    if type(a) is not int or type(b) is not int:
        return None
    a, b = a & MASK, b & MASK
    if op == 'and':
        return a & b
    if op == 'or':
        return a | b
    if op == 'xor':
        return a ^ b
    if op == 'sll':
        return (a << (b & 31)) & MASK
    if op == 'srl':
        return a >> (b & 31)
    if op == 'sra':
        return (signed(a, 32) >> (b & 31)) & MASK
    if op == 'sltu':
        return int(a < b)
    assert op == 'slt'
    return int(signed(a, 32) < signed(b, 32))


def audit(raw, bridge, prefix):
    """Check decoded execution under the assumptions in README.md.

    raw maps actual instruction PCs to (size, bits); the spans are half-open.
    All nonpadding code must belong to one of the two sized functions.
    """
    owner, code = {}, {}
    padding = {(2, 0), (2, 1), (4, 0x13)}
    for pc, (n, w) in raw.items():
        if bridge[0] <= pc < bridge[1]:
            owner[pc] = 0
        elif prefix[0] <= pc < prefix[1]:
            owner[pc] = 1
        else:
            need((n, w) in padding, f'ELF: nonpadding outside the two functions at {pc:#x}')
            continue
        op = (decode32 if n == 4 else decode16)(w)
        need(op is not None, f'text: unsupported instruction {w:#x} at {pc:#x}')
        code[pc] = op
    exit_pc = max(pc for pc in owner if owner[pc] == 0)
    exit_op = code[exit_pc]
    need(raw[exit_pc][0] == 4 and exit_op.name == 'jal' and exit_op.rd == 0 and
         (exit_pc + exit_op.imm) & MASK == REJOIN, 'bridge: terminal instruction must be JAL x0 to 0x8400e37a')

    regs = [None] * 32
    regs[0], regs[1], regs[2] = 0, ('native ra',), Frame(0)
    for r in ABI:
        regs[r] = ('incoming register', r)
    initial = tuple(regs)
    todo = deque([(bridge[0], initial, (), None)])
    seen, visited, setup, terminal = set(), set(), set(), set()
    calls = {name: set() for name in HELPERS}
    names = {addr: name for name, addr in HELPERS.items()}
    tail_sites, global_stores, stack_stores = set(), set(), set()

    while todo:
        state = todo.popleft()
        if state in seen:
            continue
        seen.add(state)
        need(len(seen) <= MAX_STATES, 'text: abstract-state bound exceeded')
        pc, value, saved, ctx = state
        visited.add(pc)
        r, mem = list(value), dict(saved)
        op, side = code[pc], owner[pc]
        n, _ = raw[pc]
        nxt = pc + n

        def enqueue(dst, to_side=side):
            need(owner.get(dst) == to_side, f'text: bad instruction boundary/extent {pc:#x} -> {dst:#x}')
            todo.append((dst, tuple(r), tuple(sorted(mem.items())), ctx))

        def put(rd, val):
            if rd == 2:
                need(isinstance(val, Frame) and -MAX_STACK <= val.offset <= 0,
                     f'text: unproved private SP at {pc:#x}')
                for off in list(mem):
                    if off < val.offset:
                        del mem[off]
            if rd:
                r[rd] = val

        def call_boundary():
            need(r[2].offset % 16 == 0 and r[3:5] == list(initial[3:5]),
                 f'text: misaligned stack or changed gp/tp at call {pc:#x}')

        def live_return():
            need(side == 1 and ctx is not None and r[1] == ('bridge link', ctx[0]),
                 f'text: unproved return link at {pc:#x}')

        def to_bridge():
            nonlocal ctx
            need(ctx is not None and r[2] == ctx[1] and tuple(r[i] for i in ABI) == ctx[2],
                 f'text: setup return does not restore ABI state at {pc:#x}')
            need(r[10] == FINAL, f'text: setup return lacks final helper result at {pc:#x}')
            dst, ctx = ctx[0], None
            enqueue(dst, 0)

        if op.name == 'branch':
            enqueue((pc + op.imm) & MASK)
            enqueue(nxt)
            continue
        if op.name in ('jal', 'jalr'):
            rd = op.rd
            need(rd in (0, 1), f'text: unsupported link register at {pc:#x}')
            if op.name == 'jal':
                dst = (pc + op.imm) & MASK
            elif (rd, op.rs, op.imm) == (0, 1, 0):  # real return, not a spelling exemption
                live_return()
                to_bridge()
                continue
            else:
                need(type(r[op.rs]) is int, f'text: unproved indirect target at {pc:#x}')
                dst = ((r[op.rs] + op.imm) & MASK) & ~1
            if pc == exit_pc:
                need(ctx is None and r[2] == Frame(0) and r[8] == BASE_CELL and r[10] == FINAL and
                     all(r[i] == initial[i] for i in ABI if i != 8),
                     'bridge: unproved rejoin SP, s0, preserved registers or a0')
                terminal.add(pc)
            elif side == 0 and rd == 1 and dst == prefix[0]:
                call_boundary()
                setup.add(pc)
                ctx = nxt, r[2], tuple(r[i] for i in ABI)
                r[1] = ('bridge link', nxt)
                enqueue(dst, 1)
            elif side == 1 and dst in names and (rd == 1 or dst == HELPERS['w17_rx_init']):
                call_boundary()
                if rd == 0:
                    live_return()
                    tail_sites.add(pc)
                name = names[dst]
                calls[name].add(pc)
                for i in VOLATILE:
                    r[i] = None
                if name == 'w17_rx_init':
                    r[10] = FINAL
                if rd == 0:
                    to_bridge()
                else:
                    enqueue(nxt)
            else:
                need(rd == 0 and owner.get(dst) == side and dst != exit_pc or
                     rd == 0 and side == 0 and dst == exit_pc,
                     f'text: forbidden/unbound transfer {pc:#x} -> {dst:#x}')
                enqueue(dst)
            continue

        if op.name in ('load', 'store'):
            at = plus(r[op.rs], op.imm)
            width = op.width
            if isinstance(at, Frame):
                off = at.offset
                need(r[2].offset <= off and off + width <= 0 and off % width == 0,
                     f'text: stack access outside private frame at {pc:#x}')
                if op.name == 'store':
                    stack_stores.add(pc)
                    for old in list(mem):
                        if off < old + 4 and old < off + width:
                            del mem[old]
                    if width == 4 and r[op.rt] is not None:
                        mem[off] = r[op.rt]
                else:
                    put(op.rd, mem.get(off) if width == 4 else None)
            elif op.name == 'store':
                need(type(at) is int and side == 1 and width == 4 and at in PREFIX_WORDS,
                     f'text: unproved/forbidden store at {pc:#x} to {at!r}')
                global_stores.add((pc, at))
            else:
                need(side == 1 and at == BASE_CELL and width == 4,
                     f'text: unproved/forbidden load at {pc:#x}')
                put(op.rd, None)  # volatile data, not a compile-time constant
        elif op.name in ('lui', 'auipc'):
            put(op.rd, (op.imm + (pc if op.name == 'auipc' else 0)) & MASK)
        elif op.name == 'unknown_result':
            put(op.rd, None)
        else:
            put(op.rd, arithmetic(op.name, r[op.rs], r[op.rt] if op.rt >= 0 else op.imm))
        enqueue(nxt)

    need(terminal and len(setup) == 1, 'bridge: no checked rejoin or not one setup call site')
    for name, sites in calls.items():
        need(sites, f'text: no reachable transfer to {name}')
    need({a for _, a in global_stores} == PREFIX_WORDS, 'text: missing prefix word store sites')
    need(all(raw[pc] in padding for pc in code.keys() - visited), 'text: unchecked nonpadding instructions')
    return dict(terminal_jal=exit_pc, setup_call_sites=sorted(setup),
                helper_call_sites={name: sorted(sites) for name, sites in calls.items()},
                helper_tail_sites=sorted(tail_sites),
                global_stores=[dict(pc=pc, address=at, bytes=4) for pc, at in sorted(global_stores)],
                stack_store_sites=sorted(stack_stores), reachable_pcs=len(visited), abstract_states=len(seen))
