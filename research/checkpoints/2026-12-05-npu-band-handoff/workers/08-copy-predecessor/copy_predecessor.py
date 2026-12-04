"""Offline RV32 reader and bounded standalone trace of the e87a copy predecessor."""
import argparse
from dataclasses import asdict, dataclass, field
import hashlib
import json
import os
from pathlib import Path
import struct
from typing import Optional

BASE, MASK = 0x84000000, 0xffffffff
PINS = {
    'W23_TX7': '3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b',
    'W23_PARENT': 'e9ca8ede0b929cd86617392c7fcecf0fddebf25596352abc0682759168069d54',
    'W23_RETAIL': 'e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643',
}
ALT = {'W23_TX7': 'W22_TX7', 'W23_PARENT': 'W22_CHILD', 'W23_RETAIL': 'W22_RETAIL'}
ROLES = dict(zip(('TX7', 'W22', 'RETAIL'), PINS))
ROLES.update({v: k for k, v in ALT.items()})
SERVICE, EMPTY_RET, WORKER, RX = 0x8400e87a, 0x8400e8e8, 0x8400ec48, 0x84009da4
COPY, COPY_LINK, GDMA = 0x8400eb32, 0x8400eb36, 0x840053a6
FWD_SITE, FWD = 0x84009eb6, 0x8400f1ea
RETAIL_WAIT, RETAIL_RET = 0x840053d6, 0x840053e2
HART, CHANNEL, LENGTH = 2, 1, 0x4c
IO, DONE = 0x1fb30000, 0x1fb30204
STORE_PCS = (0x840053b6, 0x840053c2, 0x840053ca)
SENTINEL, STACK, SP = 0x10000000, 0x10010000, 0x10011000
RAM, RAM_SIZE, GP = 0x3e900000, 0x80000, 0x3e9013a8
CASES = {'empty': 'empty', 'normal': 'normal', 'no-record': 'empty', 'normal-record': 'normal'}


def require(ok, message):
    if not ok:
        raise ValueError(message)


@dataclass(frozen=True)
class Image:
    role: str
    code: bytes = field(repr=False)
    digest: str = field(init=False)

    def __post_init__(self):
        role = ROLES.get(self.role, self.role)
        require(role in PINS and type(self.code) is bytes, 'expected a named full raw CODE file')
        digest = hashlib.sha256(self.code).hexdigest()
        require(digest == PINS[role], f'{role}: whole-file CODE SHA-256 mismatch ({digest})')
        object.__setattr__(self, 'role', role)
        object.__setattr__(self, 'digest', digest)

    def region(self, start, end):
        require(BASE <= start < end <= BASE + len(self.code), f'outside pinned CODE: {start:#x}')
        return self.code[start - BASE:end - BASE]


def local_path(role):
    role = ROLES.get(role, role)
    require(role in PINS, 'unknown CODE cohort')
    return os.environ.get(role) or os.environ.get(ALT[role])


def load(role, path=None):
    path = local_path(role) if path is None else path
    require(path, f'set {role} to a local full CODE file')
    path = Path(path)
    require(path.is_file(), 'expected a local CODE file')
    return Image(role, path.read_bytes())


def sx(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def decode_bytes(raw, pc):
    """Decode just the RV32I/C instructions used by the static reader."""
    require(len(raw) >= 2 and pc % 2 == 0, 'short or unaligned instruction')
    h = int.from_bytes(raw[:2], 'little')
    if h & 3 != 3:
        tag, rs = h & 0xe003, (h >> 7) & 31
        if tag in (0x2001, 0xa001):
            d = ((h >> 1) & 0xb00) | ((h >> 7) & 0x10) | ((h << 2) & 0x400)
            d |= ((h >> 1) & 0x40) | ((h << 1) & 0x80) | ((h >> 2) & 0xe) | ((h << 3) & 0x20)
            rd = int(tag == 0x2001)
            return 2, ('c.jal' if rd else 'c.j', rd, (pc + sx(d, 12)) & MASK, pc + 2 if rd else None)
        if tag == 0x4001:
            return 2, ('c.li', rs, sx(((h >> 7) & 32) | ((h >> 2) & 31), 6))
        if tag == 0xc000:
            offset = ((h >> 7) & 0x38) | ((h >> 4) & 4) | ((h << 1) & 0x40)
            return 2, ('c.sw', 8 + ((h >> 2) & 7), 8 + ((h >> 7) & 7), offset)
        if h & 0xf07f == 0x8002 and rs:
            return 2, ('c.jr', rs)
    elif len(raw) >= 4 and h & 0x1f != 0x1f:
        w = int.from_bytes(raw[:4], 'little')
        op, rd, f3, rs1, rs2 = w & 127, (w >> 7) & 31, (w >> 12) & 7, (w >> 15) & 31, (w >> 20) & 31
        imm = sx(w >> 20, 12)
        if op == 0x6f:
            d = ((w >> 31) << 20) | (w & 0xff000) | ((w >> 9) & 0x800) | ((w >> 20) & 0x7fe)
            return 4, ('jal', rd, (pc + sx(d, 21)) & MASK, pc + 4 if rd else None)
        if op == 0x63 and f3 == 1:
            d = ((w >> 31) << 12) | ((w << 4) & 0x800) | ((w >> 20) & 0x7e0) | ((w >> 7) & 0x1e)
            return 4, ('bne', rs1, rs2, (pc + sx(d, 13)) & MASK)
        if op == 0x13 and f3 == 0:
            return 4, ('addi', rd, rs1, imm)
        if op == 0x13 and f3 == 1 and w >> 25 == 0:
            return 4, ('slli', rd, rs1, rs2)
        if op == 0x67 and f3 == 0:
            return 4, ('jalr', rd, rs1, imm)
        if op == 0x03 and f3 == 2:
            return 4, ('lw', rd, rs1, imm)
        if op == 0x23 and f3 == 2:
            return 4, ('sw', rs2, rs1, sx(((w >> 25) << 5) | rd, 12))
    raise ValueError(f'unsupported instruction at {pc:#010x}')


def decode(image, pc):
    return decode_bytes(image.region(pc, pc + 4), pc)


def attest(image):
    """Read virtual-addressed instructions from the pinned linked CODE, without executing them."""
    require(type(image) is Image, 'expected a pinned Image')

    def check(pc, width, *op):
        got = decode(image, pc)
        require(got == (width, op), f'{image.role}: unexpected decode at {pc:#x}: {got}')

    worker = []
    check(0x8400ecba, 2, 'c.li', 9, 5)
    for band, first, next_call in ((0, 0x8400ed68, 0x8400edd8), (1, 0x8400ed20, 0x8400ed8e)):
        check(first - 4, 2, 'c.li', 10, band)
        check(first, 2, 'c.jal', 1, SERVICE, first + 2)
        check(first + 2, 4, 'bne', 8, 9, next_call - 6)
        check(next_call - 6, 4, 'addi', 11, 8, -6)
        check(next_call - 2, 2, 'c.li', 10, band)
        check(next_call, 4, 'jal', 1, RX, next_call + 4)
        worker.append({'band': band, 'service_call': (first, 2, SERVICE, first + 2),
                       'next_if_s0_ne_5': (next_call, 4, RX, next_call + 4), 'next_a1': 's0-6'})
    check(EMPTY_RET, 2, 'c.jr', 1)
    check(COPY, 4, 'jal', 1, GDMA, COPY_LINK)
    check(FWD_SITE, 4, 'jal', 1, FWD, FWD_SITE + 4)

    checked_target = None
    retail = None
    detour = None
    if image.role == 'W23_RETAIL':
        check(GDMA, 4, 'slli', 15, 10, 4)
        check(STORE_PCS[0], 4, 'sw', 11, 17, 0)
        check(STORE_PCS[1], 4, 'sw', 12, 16, 0)
        check(STORE_PCS[2], 2, 'c.sw', 13, 15, 0)
        check(RETAIL_WAIT, 4, 'lw', 15, 14, 0x204)
        check(0x840053de, 4, 'sw', 10, 14, 0x204)
        require(decode(image, RETAIL_RET) in ((2, ('c.jr', 1)), (4, ('jalr', 0, 1, 0))), 'unexpected retail ret')
        retail = {'request_stores': STORE_PCS, 'first_done_load': RETAIL_WAIT,
                  'ack_not_executed': 0x840053de, 'ret_not_executed': RETAIL_RET}
    else:
        width, op = decode(image, GDMA)
        require(op[0] in ('jal', 'c.j') and op[1] == 0 and op[3] is None, 'expected a no-link GDMA detour')
        checked_target = op[2]
        require(checked_target not in (RX, FWD) and
                not (GDMA <= checked_target <= RETAIL_RET or SERVICE <= checked_target <= WORKER),
                'detour is not separate from the stock and publication routes')
        image.region(checked_target, checked_target + 2)
        detour = (GDMA, width, checked_target, None)

    return {'worker_pc': WORKER, 'worker_static_only': tuple(worker),
            'copy_call': (COPY, 4, GDMA, COPY_LINK), 'documented_hart_channel': (HART, CHANNEL),
            'checked_target': checked_target, 'detour_no_link': detour, 'retail_static': retail,
            'separate_publication_static_only': (FWD_SITE, 4, FWD, FWD_SITE + 4)}


def is_predecessor(hart, channel, caller, site, target, link):
    """Route-local attribution, not an inventory of GDMA owners or a hart measurement."""
    return (hart, channel, caller, site, target, link) == (HART, CHANNEL, SERVICE, COPY, GDMA, COPY_LINK)


@dataclass(frozen=True)
class Band:
    in_ptr: int
    in_cursor: int
    out_ptr: int
    out_data: int
    out_cursor: int
    records: int
    desc: int
    buffers: int
    source: int
    record_index: int
    out_count: int


BANDS = (
    Band(0x3e902acc, 0x3e90395a, 0x3e9021ec, 0x3e902cf8, 0x3e903978,
         0x3e910000, 0x3e914000, 0x3e920000, 0x3e91a000, 5, 512),
    Band(0x3e9021e8, 0x3e90390c, 0x3e90459c, 0x3e902ab4, 0x3e9021f4,
         0x3e912000, 0x3e916000, 0x3e940000, 0x3e91a100, 7, 1024),
)


def bus(address):
    return (address & 0x3fffffff) | 0x80000000


def fixture(vm, band, normal):
    """Initialize only local RAM rings, backing storage and their selectors."""
    for i, b in enumerate(BANDS):
        for address, value in ((b.in_ptr, b.records), (b.out_ptr, b.desc), (b.out_data, b.buffers)):
            vm.mem_write(address, struct.pack('<I', value))
        vm.mem_write(b.in_cursor, struct.pack('<H', b.record_index))
        vm.mem_write(b.out_cursor, struct.pack('<H', b.out_count - 1))
        vm.mem_write(b.records, struct.pack('<4I', 0, 0, 0xffff, 0) * 512)
        vm.mem_write(b.desc, b''.join(struct.pack('<4I', bus(b.buffers + j * 256), 0x80000000, 0, 0)
                                      for j in range(b.out_count)))
        vm.mem_write(b.source, bytes(range(LENGTH)))
        if i == band and normal:
            vm.mem_write(b.records + b.record_index * 16,
                         struct.pack('<4I', b.source, 0x30 + i, (LENGTH << 16) | (0x12 + i), 1))


@dataclass(frozen=True)
class Access:
    pc: int
    kind: str
    address: int
    width: int
    value: Optional[int]


@dataclass(frozen=True)
class Trace:
    band: int
    case: str
    stop: str
    pc: int
    ra: int
    a0: int
    abi_restored: Optional[bool]
    pcs: tuple
    accesses: tuple
    request: Optional[tuple]  # real eb32 arguments: channel, bus source, bus destination, length


def trial(image, band, case):
    """The only native start is e87a with a normal ABI; never execute a return from GDMA."""
    require(band in (0, 1) and case in CASES, 'expected a supported band and case')
    case = CASES[case]
    normal = case == 'normal'
    target = attest(image)['checked_target']
    retail = normal and target is None

    import unicorn as u
    from unicorn import riscv_const as rv

    vm = u.Uc(u.UC_ARCH_RISCV, u.UC_MODE_RISCV32)
    X = tuple(getattr(rv, f'UC_RISCV_REG_X{i}') for i in range(32))
    PC = rv.UC_RISCV_REG_PC
    page = 0x1000
    vm.mem_map(BASE, (len(image.code) + page - 1) & -page, u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.mem_write(BASE, image.code)
    vm.mem_map(RAM, RAM_SIZE, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_map(STACK, 2 * page, u.UC_PROT_READ | u.UC_PROT_WRITE)
    if retail:
        # Store-only sink. The real load must fault; no DONE value is modeled.
        vm.mem_map(IO, page, u.UC_PROT_WRITE)
    vm.mem_map(SENTINEL, page, u.UC_PROT_EXEC)
    vm.mem_write(SENTINEL, b'\x13\x00\x00\x00')
    fixture(vm, band, normal)

    saved = (2, 3, 4, 8, 9, *range(18, 28))
    for r in saved[3:]:
        vm.reg_write(X[r], 0x12340000 + r)
    for r, value in ((1, SENTINEL), (2, SP), (3, GP), (10, band)):
        vm.reg_write(X[r], value)

    def regs(indices):
        return tuple(vm.reg_read(X[r]) for r in indices)

    abi = regs(saved)
    b = BANDS[band]
    record = b.records + b.record_index * 16
    current = b.out_count - 1
    argv = (CHANNEL, bus(b.source), bus(b.buffers + 256 * current), LENGTH)
    store_plan = tuple(Access(pc, 'request-store', IO + CHANNEL * 16 + 4 * i, 4, value)
                       for i, (pc, value) in enumerate(zip(STORE_PCS, (*argv[1:3], (LENGTH << 16) | 0x23))))
    reads = {(b.in_ptr, 4), (b.in_cursor, 2), (record + 12, 1)}
    if normal:
        reads.update(((record + 8, 2), (record + 10, 2), (record, 4), (b.out_ptr, 4),
                      (b.out_data, 4), (b.out_cursor, 2), (b.desc + 16 * current + 4, 4), (b.desc + 4, 4)))
    else:
        reads.add((0x3e904640, 4))
    pcs, accesses, stores = [], [], []
    request = None
    done_blocked = False
    entered = False
    until = (target or 0) if normal else SENTINEL

    def code(uc, pc, size, _):
        nonlocal request, entered
        if until and pc == until:
            uc.emu_stop()
            return
        previous = pcs[-1] if pcs else None
        require(pcs or pc == SERVICE, 'unexpected initial PC')
        in_prefix = SERVICE <= pc <= COPY and not entered
        in_retail = retail and entered and GDMA < pc <= RETAIL_WAIT
        require(in_prefix or in_retail or (normal and pc == GDMA and previous == COPY),
                f'outside the ordinary service prefix: {pc:#x}')
        if pc == COPY:
            request = regs(range(10, 14))
            require(normal and request == argv and regs((1,)) == (SENTINEL,), 'unexpected e87a request')
        if pc == GDMA:
            require(previous == COPY and request == regs(range(10, 14)) and
                    is_predecessor(HART, request[0], SERVICE, previous, pc, regs((1,))[0]),
                    'GDMA did not come from the real service call')
            entered = True
        pcs.append(pc)

    def memory(uc, kind, address, size, value, _):
        if SP - 0x50 <= address and address + size <= SP:
            return  # the routine's own ABI stack traffic is not in the data trace
        pc = pcs[-1]
        if kind == u.UC_MEM_READ:
            if retail and pc == RETAIL_WAIT and (address, size) == (DONE, 4):
                return  # only the protection-fault hook below records this attempted load
            require((address, size) in reads, f'unexpected guest read at {pc:#x}: {address:#x}/{size}')
            data = int.from_bytes(uc.mem_read(address, size), 'little')  # synthetic RAM only
            accesses.append(Access(pc, 'read', address, size, data))
        else:
            event = Access(pc, 'request-store', address, size, value & MASK)
            require(retail and entered and len(stores) < len(store_plan) and event == store_plan[len(stores)],
                    f'unexpected guest data store at {pc:#x}: {address:#x}/{size}')
            stores.append(event)
            accesses.append(event)

    def protected_read(_uc, _kind, address, size, _value, _):
        nonlocal done_blocked
        require(retail and not done_blocked and pcs[-1] == RETAIL_WAIT and (address, size) == (DONE, 4)
                and tuple(stores) == store_plan, 'unexpected protected read')
        accesses.append(Access(RETAIL_WAIT, 'done-load-blocked', DONE, 4, None))
        done_blocked = True
        return False  # leave the address unreadable

    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    vm.hook_add(u.UC_HOOK_MEM_READ_PROT, protected_read)
    try:
        vm.emu_start(SERVICE, until, count=256)
    except u.UcError as error:
        if not done_blocked or error.errno != u.UC_ERR_READ_PROT:
            raise

    pc = pcs[-1] if done_blocked else vm.reg_read(PC)
    ra, a0 = regs((1, 10))
    restored = None
    if not normal:
        restored = regs(saved) == abi
        require(pc == SENTINEL and ra == SENTINEL and pcs[-1] == EMPTY_RET and a0 == 0
                and restored and request is None and not stores, 'empty fixture did not return normally')
        stop = 'empty-return'
    elif retail:
        require(pc == RETAIL_WAIT and done_blocked and ra == COPY_LINK, 'expected a blocked first DONE load')
        stop = 'retail-first-done-load'
    else:
        require(pc == target and pcs[-2:] == [COPY, GDMA] and ra == COPY_LINK and not stores
                and request == regs(range(10, 14)), 'expected the no-link detour boundary')
        stop = 'checked-target-before-access'
    return Trace(band, case, stop, pc, ra, a0, restored, tuple(pcs), tuple(accesses), request)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', choices=(*PINS, *ROLES), required=True)
    parser.add_argument('--band', choices=(0, 1), type=int, default=0)
    parser.add_argument('--case', choices=CASES, default='empty')
    parser.add_argument('--static-only', action='store_true', help='decode pinned sites without running a fixture')
    args = parser.parse_args()
    image = load(args.image)
    report = {'cohort': image.role, 'code_sha256': image.digest, 'static': attest(image)}
    if not args.static_only:
        report['standalone'] = asdict(trial(image, args.band, args.case))
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
