"""W20/W22 ordinary RX runtime comparison, using local full CODE images only."""
import argparse
from dataclasses import asdict, dataclass, field
import hashlib
import json
import os
from pathlib import Path
import struct
from typing import Optional


PINS = {
    'W22_PARENT': '9c1b02d1576156746153e50198421a76d88f6e6bc7b424d76b41614374d5e22e',
    'W22_CHILD': 'e9ca8ede0b929cd86617392c7fcecf0fddebf25596352abc0682759168069d54',
    'W22_TX7': '3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b',
    'W22_RETAIL': 'e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643',
}
BODY_SHA = 'c204ef9345e3593a2e0f1599274c2ca2213b23f71c4c6e3dce8e3decbce4fbf2'
MASK = 0xffffffff
BASE = 0x84000000
RX, RX_END, RX_RET = 0x84009da4, 0x84009fc8, 0x84009f12
CALL, LINK, POP = 0x84009e74, 0x84009e78, 0x84004c16
POP_RETS = (0x84004cb2, 0x84004cca)
OWNER_CHECK, POP_CHECK, CALLER_CHECK = 0x84009e32, 0x84004c78, 0x84009e7a
ORIG_START_CALL, ORIG_START_LINK = 0x8400a0e0, 0x8400a0e4
SETUP, START_CALL, START_LINK = 0x84055bf2, 0x84055c32, 0x84055c34
NEW_POP = 0x84057000
FWD, NOTIFY, PUT, DIAG = 0x8400f1ea, 0x8400f1b4, 0x84004b96, 0x8400bad6
HELPERS = {
    0x84009eb6: (FWD, 0x84009eba),
    0x84009f58: (NOTIFY, 0x84009f5c),
    0x84009f6c: (PUT, 0x84009f70),
    0x84009f9e: (NOTIFY, 0x84009fa2),
    0x84009fb8: (DIAG, 0x84009fbc),
}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Image:
    role: str
    code: bytes = field(repr=False)
    digest: str = field(init=False)

    def __post_init__(self):
        require(self.role in PINS and isinstance(self.code, bytes), 'expected a named, immutable full CODE image')
        digest = sha(self.code)
        require(digest == PINS[self.role], f'{self.role}: full CODE SHA-256 mismatch ({digest})')
        object.__setattr__(self, 'digest', digest)

    def region(self, lo, hi):
        require(BASE <= lo < hi <= BASE + len(self.code), f'{self.role}: address outside CODE')
        return self.code[lo - BASE:hi - BASE]


def load(role, path=None):
    path = os.environ.get(role) if path is None else path
    require(path, f'set {role} to a local full CODE file')
    return Image(role, Path(path).read_bytes())


def sx(n, bits):
    sign = 1 << (bits - 1)
    return (n ^ sign) - sign


def decode(image, pc):
    """Small RV32/IMAC decoder for the pinned sites; returns (size, operands)."""
    h = int.from_bytes(image.region(pc, pc + 2), 'little')
    if h & 3 != 3:
        rs = (h >> 7) & 31
        if h & 0xf07f == 0x9002 and rs:
            return 2, ('c.jalr', rs, pc + 2)
        if h & 0xf07f == 0x8002 and rs:
            return 2, ('c.jr', rs)
        if h & 0xe003 == 0x4001:
            return 2, ('c.li', rs, sx(((h >> 7) & 32) | ((h >> 2) & 31), 6))
        if h & 0xe003 == 0xc001:
            d = ((h >> 4) & 0x100) | ((h >> 7) & 0x18) | ((h << 1) & 0xc0) | ((h >> 2) & 6) | ((h << 3) & 0x20)
            return 2, ('c.beqz', 8 + ((h >> 7) & 7), (pc + sx(d, 9)) & MASK)
    elif h & 0x1f != 0x1f:
        w = int.from_bytes(image.region(pc, pc + 4), 'little')
        op, rd, f3, rs1, rs2 = w & 127, (w >> 7) & 31, (w >> 12) & 7, (w >> 15) & 31, (w >> 20) & 31
        imm = sx(w >> 20, 12)
        if op == 0x6f:
            d = ((w >> 31) << 20) | (w & 0xff000) | ((w >> 9) & 0x800) | ((w >> 20) & 0x7fe)
            return 4, ('jal', rd, (pc + sx(d, 21)) & MASK, pc + 4)
        if op == 0x63 and f3 in (0, 1, 5, 7):
            d = ((w >> 31) << 12) | ((w << 4) & 0x800) | ((w >> 20) & 0x7e0) | ((w >> 7) & 0x1e)
            names = {0: 'beq', 1: 'bne', 5: 'bge', 7: 'bgeu'}
            return 4, (names[f3], rs1, rs2, (pc + sx(d, 13)) & MASK)
        if op in (0x17, 0x37):
            return 4, ('auipc' if op == 0x17 else 'lui', rd, w & 0xfffff000)
        if op == 0x13 and f3 in (0, 7):
            return 4, ('addi' if f3 == 0 else 'andi', rd, rs1, imm)
        if op == 0x13 and f3 == 1 and w >> 25 == 0:
            return 4, ('slli', rd, rs1, rs2)
        if op == 0x03 and f3 == 2:
            return 4, ('lw', rd, rs1, imm)
        if op == 0x67 and f3 == 0:
            return 4, ('jalr', rd, rs1, imm)
        if op == 0x73 and f3 == 2:
            return 4, ('csrrs', rd, w >> 20, rs1)
    raise ValueError(f'{image.role}: unexpected instruction at {pc:#010x}')


RAM, GP = 0x3e900000, 0x3e9013a8
CURSORS, RING_BASES, POOL_PTR = GP + 0x3d4, RAM + 0x1f28, RAM + 0x2ab8
STAT_PTRS = (RAM + 0x1f04, RAM + 0x1f18, RAM + 0x1f08)
STAT = (RAM + 0x3000, RAM + 0x3200, RAM + 0x3400)
FAIL, DIAG_FLAG = RAM + 0x46d4, RAM + 0x4640
ID_CUR, ID_SEL, ID_LIMIT = RAM + 0x1bb4, RAM + 0x1bb8, GP - 0x7e8
ID_TABLE, ID_BOUND, ID_COUNT = GP + 0x7dc, GP + 0x7ec, GP + 0x7f0
PORT, PUB = 0x1ec03000, 0x1fb50908


def attest(image):
    """Verify actual code sites before executing any runtime fixture."""
    pins = {
        RX: ('slli', 14, 10, 2),
        0x84009da8: ('addi', 15, 3, 0x3d4),
        0x84009e1a: ('andi', 9, 10, 0xff),
        0x84009e26: ('slli', 13, 27, 5),
        0x84009e2e: ('lw', 25, 26, 4),
        OWNER_CHECK: ('bge', 25, 0, 0x84009fa4),
        0x84009e36: ('c.li', 15, 1),
        0x84009e40: ('beq', 9, 15, 0x84009e56),
        0x84009e4c: ('c.beqz', 9, 0x84009e56),
        CALL: ('jal', 1, POP, LINK),
        LINK: ('c.li', 12, -1),
        CALLER_CHECK: ('beq', 10, 12, 0x84009f18),
        0x84009ebe: ('beq', 10, 14, 0x84009f66),
        RX_RET: ('c.jr', 1),
        POP: ('csrrs', 12, 0xf14, 0),
        POP_CHECK: ('beq', 14, 13, 0x84004cb4),
    }
    pins.update({site: ('jal', 1, dest, link) for site, (dest, link) in HELPERS.items()})
    for pc, expected in pins.items():
        got = decode(image, pc)[1]
        require(got == expected, f'{image.role}: {pc:#010x}: expected {expected}, got {got}')
    for pc, slot in zip((0x84009e44, 0x84009e38, 0x84009e4e), STAT_PTRS):
        _, hi = decode(image, pc)
        _, lo = decode(image, pc + 4)
        require(hi[:2] == ('auipc', 8) and lo[:3] == ('addi', 8, 8)
                and (pc + hi[2] + lo[3]) & MASK == slot, f'{image.role}: statistics selector changed')

    for ret in POP_RETS:
        size, op = decode(image, ret)
        require(op in (('c.jr', 1), ('jalr', 0, 1, 0)), f'{image.role}: unexpected pop return at {ret:#x}')
    routes = {'runtime': (RX, CALL, POP, LINK), 'pop_end': POP_RETS[-1] + size}
    if image.role in ('W22_PARENT', 'W22_CHILD'):
        _, setup = decode(image, SETUP)
        _, jalr = decode(image, START_CALL)
        if image.role == 'W22_PARENT':
            require(setup == ('addi', 25, 18, -1002), 'W20 startup ADDI changed')
            dest = (0x84005000 + setup[3]) & MASK
            require(dest == POP, 'W20 startup target changed')
        else:
            require(setup == ('lui', 25, NEW_POP), 'W22 startup LUI changed')
            dest = setup[2]
            require(sha(image.region(dest, dest + 144)) == BODY_SHA, 'W22 startup body changed')
        require(jalr == ('c.jalr', 25, START_LINK), f'{image.role}: startup C.JALR/link changed')
        routes['source_startup'] = (SETUP, setup[0], START_CALL, dest, jalr[2])
    else:
        require(decode(image, ORIG_START_CALL) == (4, ('jal', 1, POP, ORIG_START_LINK)),
                f'{image.role}: original startup edge changed')
        routes['original_startup'] = (RX_END, ORIG_START_CALL, POP, ORIG_START_LINK)
    return routes


def attest_pair(parent, child):
    require((parent.role, child.role) == ('W22_PARENT', 'W22_CHILD'), 'use independent W20 and W22 images')
    p, c = attest(parent), attest(child)
    require(p['pop_end'] == c['pop_end'], 'original pop extent changed')
    windows = {}
    for name, lo, hi in (('caller', RX, RX_END), ('original_pop', POP, p['pop_end']),
                         ('source_start_c_jalr', START_CALL, START_LINK)):
        a, b = parent.region(lo, hi), child.region(lo, hi)
        require(a == b, f'W20/W22 {name} bytes differ')
        windows[name] = (lo, hi, sha(a))
    require(parent.region(SETUP, SETUP + 4) != child.region(SETUP, SETUP + 4), 'startup setup was aliased')
    require(parent.region(NEW_POP, NEW_POP + 144) != child.region(NEW_POP, NEW_POP + 144), 'startup body was aliased')
    return {'parent_code': parent.digest, 'child_code': child.digest, 'parent': p, 'child': c, 'equal_windows': windows}


DESC, TABLE, STACK, END = 0x46000000, 0x46200000, 0x46400000, 0x46510000
SP = STACK + 0xfc0
POOL = 0x93000000  # Aligned synthetic guest pool in the same address domain as descriptor +8.
SLOTS, STRIDE, FREE = 1024, 32, 128
RING_CUR = (17, 1023)
CURRENT = (3, FREE - 1)
SELECTOR, HART, READBACK = 0xb3, 0, 0x10000
SLOT = (SELECTOR & 31) << 2
LENGTH, REARM = 96, 0x800
CASES = ('no-descriptor', 'owned', 'empty-pop', 'diagnostic')
PHASES = ('call', 'pop-return', 'boundary')
ABI = (2, 3, 4, 8, 9, *range(18, 28))


def desc_addr(ring):
    return DESC + (ring * SLOTS + RING_CUR[ring]) * STRIDE


@dataclass(frozen=True)
class Trace:
    stop: str
    pc: int
    ra: int
    args: tuple
    pcs: tuple
    # (guest instruction PC, r/w, address, width, value); excludes host setup/snapshots.
    mem: tuple
    hart_reads: tuple
    pop_link: Optional[int]
    pop_a0: Optional[int]
    pop_abi_ok: Optional[bool]
    outer_abi_ok: Optional[bool]
    state: dict

    def successor(self, pc):
        for before, after in zip(self.pcs, self.pcs[1:]):
            if before == pc:
                return after
        return None


def trial(image, ring, case, phase='boundary'):
    """Run actual 9da4 and, when reached, actual 4c16. No modeled function returns."""
    require(ring in (0, 1) and case in CASES and phase in PHASES, 'unknown ordinary fixture/phase')
    owned = case in ('owned', 'empty-pop')
    require(owned or phase == 'boundary', 'no pop boundary on the no-descriptor path')
    route = attest(image)
    pop_end = route['pop_end']
    import unicorn as ucn
    from unicorn import riscv_const as rv

    vm = ucn.Uc(ucn.UC_ARCH_RISCV, ucn.UC_MODE_RISCV32)
    R = [getattr(rv, 'UC_RISCV_REG_X' + str(i)) for i in range(32)]
    pc_reg = rv.UC_RISCV_REG_PC
    vm.mem_map(BASE, (len(image.code) + 4095) & ~4095, ucn.UC_PROT_READ | ucn.UC_PROT_EXEC)
    vm.mem_write(BASE, image.code)
    for lo, hi in ((RX, RX_END), (POP, pop_end)):
        require(bytes(vm.mem_read(lo, hi - lo)) == image.region(lo, hi), 'mapped CODE differs from pinned input')
    for base, size in ((RAM, 0x5000), (DESC, 2 * SLOTS * STRIDE), (TABLE, 4096), (PORT, 4096),
                       (PUB & ~4095, 4096), (STACK, 4096), (POOL, (2 * SLOTS + FREE) * 0x800)):
        vm.mem_map(base, size, ucn.UC_PROT_READ | ucn.UC_PROT_WRITE)
    vm.mem_map(END, 4096, ucn.UC_PROT_READ | ucn.UC_PROT_EXEC)

    def put(addr, value, size=4):
        vm.mem_write(addr, value.to_bytes(size, 'little'))

    descriptors = bytearray(2 * SLOTS * STRIDE)
    for i in range(2 * SLOTS):
        struct.pack_into('<II', descriptors, i * STRIDE + 4, REARM, POOL + i * 0x800)
    vm.mem_write(DESC, bytes(descriptors))
    if owned:
        put(desc_addr(ring) + 4, 0x80000000 | LENGTH)
    for i, cur in enumerate(RING_CUR):
        put(CURSORS + i * 4, cur)
        put(RING_BASES + i * 4, DESC + i * SLOTS * STRIDE)
        put(PUB + 16 * i, (cur - 1) % SLOTS)
        put(STAT[i] + 0x104, 13 + i)
        put(STAT[i] + 0x54, 31 + i)
    for addr, target in zip(STAT_PTRS, STAT):
        put(addr, target)
    put(STAT[2] + 0x50, 29)
    put(STAT[2] + 0x54, 53)
    put(FAIL, 37)
    put(POOL_PTR, POOL)
    put(DIAG_FLAG, int(case == 'diagnostic'))
    cur = CURRENT[ring]
    nxt = (cur + 1) % FREE
    put(ID_CUR, cur, 2)
    put(ID_SEL, SELECTOR)
    put(ID_LIMIT, FREE)
    put(ID_BOUND, nxt if case == 'empty-pop' else (nxt + 1) % FREE, 2)
    put(ID_TABLE, TABLE)
    put(ID_COUNT, 7)
    vm.mem_write(TABLE, struct.pack(f'<{FREE}H', *range(2 * SLOTS, 2 * SLOTS + FREE)))
    put(PORT + SLOT, READBACK)

    for i in range(1, 32):
        vm.reg_write(R[i], 0x1beb0010 + 17 * i)
    for i, val in ((1, END), (2, SP), (3, GP), (10, ring), (11, 1)):
        vm.reg_write(R[i], val)

    def regs(cpu, indexes):
        return tuple(cpu.reg_read(R[i]) for i in indexes)

    outer_abi = regs(vm, ABI)
    pcs, mem, hart_reads = [], [], []
    stop = call_abi = pop_link = pop_a0 = pop_abi_ok = None

    def on_code(cpu, pc, size, _):
        nonlocal stop, call_abi, pop_link, pop_a0, pop_abi_ok
        if pc == END:
            cpu.emu_stop()
            return
        last = pcs[-1] if pcs else None
        pcs.append(pc)
        if pc in (FWD, NOTIFY, PUT, DIAG):
            require(HELPERS.get(last) == (pc, cpu.reg_read(R[1])), 'helper entered without its native link')
            stop = 'helper-entry'
            cpu.emu_stop()
            return
        require(RX <= pc < RX_END or POP <= pc < pop_end, f'unexpected execution at {pc:#010x}')
        if pc == CALL:
            require(call_abi is None, 'fixture exceeded one pop')
            call_abi = regs(cpu, ABI)
            if phase == 'call':
                stop = 'before-call'
                cpu.emu_stop()
        elif pc == POP:
            pop_link = cpu.reg_read(R[1])
            require(last == CALL and pop_link == LINK and size == 4, 'wrong native pop edge')
            # The only instruction substitution: the architecturally read-only hart ID.
            hart_reads.append((pc, HART))
            cpu.reg_write(R[12], HART)
            cpu.reg_write(pc_reg, pc + 4)
        elif pc == LINK:
            require(last in POP_RETS and pop_link == LINK and cpu.reg_read(R[1]) == LINK,
                    'not a return from the original pop')
            pop_a0 = cpu.reg_read(R[10])
            pop_abi_ok = regs(cpu, ABI) == call_abi
            if phase == 'pop-return':
                stop = 'at-pop-return'
                cpu.emu_stop()

    def on_mem(cpu, access, addr, width, value, _):
        read = access == ucn.UC_MEM_READ
        observed = int.from_bytes(cpu.mem_read(addr, width), 'little') if read else value & ((1 << (8 * width)) - 1)
        mem.append((pcs[-1], 'r' if read else 'w', addr, width, observed))

    vm.hook_add(ucn.UC_HOOK_CODE, on_code)
    vm.hook_add(ucn.UC_HOOK_MEM_READ | ucn.UC_HOOK_MEM_WRITE, on_mem)
    vm.emu_start(RX, END, count=500)
    pc = vm.reg_read(pc_reg)
    if pc == END and stop is None:
        require(pcs[-1] == RX_RET, 'outer return did not use the runtime epilogue')
        stop = 'caller-return'
    require(stop is not None, f'{image.role}: no known boundary in instruction budget; PC {pc:#010x}')
    require({'call': stop == 'before-call' and pc == CALL,
             'pop-return': stop == 'at-pop-return' and pc == LINK,
             'boundary': stop in ('helper-entry', 'caller-return')}[phase], 'did not reach requested phase')

    def get(addr, size=4):
        return int.from_bytes(vm.mem_read(addr, size), 'little')

    state = {
        'cursor': tuple(get(CURSORS + 4 * i) for i in range(2)),
        'descriptor': tuple((get(desc_addr(i) + 4), get(desc_addr(i) + 8)) for i in range(2)),
        'publish': tuple(get(PUB + 16 * i) for i in range(2)),
        'attempts': tuple(get(s + 0x104) for s in STAT[:2]),
        'caller_misses': tuple(get(s + 0x54) for s in STAT[:2]),
        'failures': get(FAIL),
        'id_cursor': get(ID_CUR, 2), 'id_count': get(ID_COUNT),
        'id_success': get(STAT[2] + 0x50), 'id_empty': get(STAT[2] + 0x54),
    }
    return Trace(stop, pc, vm.reg_read(R[1]), regs(vm, range(10, 15)), tuple(pcs), tuple(mem), tuple(hart_reads),
                 pop_link, pop_a0, pop_abi_ok, regs(vm, ABI) == outer_abi if pc == END else None, state)


def compare_trial(parent, child, ring, case, phase='boundary'):
    require((parent.role, child.role) == ('W22_PARENT', 'W22_CHILD'), 'use independent W20 and W22 images')
    a, b = trial(parent, ring, case, phase), trial(child, ring, case, phase)
    require(a == b, f'W20/W22 native trace mismatch: ring={ring} case={case} phase={phase}')
    return a, b


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', choices=PINS, help='run one image; default independently loads W22_PARENT and W22_CHILD')
    parser.add_argument('--ring', type=int, choices=(0, 1), default=0)
    parser.add_argument('--case', choices=CASES, default='owned')
    parser.add_argument('--phase', choices=PHASES, default='boundary')
    args = parser.parse_args()
    if args.image:
        image = load(args.image)
        report = {'code': image.digest, 'routes': attest(image),
                  'trace': asdict(trial(image, args.ring, args.case, args.phase))}
    else:
        p, c = load('W22_PARENT'), load('W22_CHILD')
        report = attest_pair(p, c)
        a, _ = compare_trial(p, c, args.ring, args.case, args.phase)
        report['equal_native_trace'] = asdict(a)
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
