"""Offline, one-call RV32 trace of the native RX consumer at 0x84009da4."""
import argparse
from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import struct

CODE_SHA = {  # s1: full, raw CODE hashes (not whole firmware or ELF)
    "W22_TX7": "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
    "W22_PARENT": "9c1b02d1576156746153e50198421a76d88f6e6bc7b424d76b41614374d5e22e",
    "W22_RETAIL": "e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643",
}
BASE = 0x84000000
ENTRY, STARTUP = 0x84009DA4, 0x84009FC8
POP, POP_END = 0x84004C16, 0x84004CCC
POP_SITE, POP_LINK = 0x84009E74, 0x84009E78
OWN_BRANCH, POP_BRANCH, ID_BRANCH = 0x84009E32, 0x84009E7A, 0x84004C78
CALLS = {  # site, target, link; includes static-only helper boundaries
    "pop": (POP_SITE, POP, POP_LINK),
    "transfer": (0x84009EB6, 0x8400F1EA, 0x84009EBA),
    "put-old-id": (0x84009F6C, 0x84004B96, 0x84009F70),
    "notify-batch": (0x84009F58, 0x8400F1B4, 0x84009F5C),
    "notify-tail": (0x84009F9E, 0x8400F1B4, 0x84009FA2),
    "diagnostic": (0x84009FB8, 0x8400BAD6, 0x84009FBC),
}
RAM, GP = 0x3E900000, 0x3E9013A8
CURSORS, RING_PTRS = GP + 0x3D4, 0x3E901F28
STATS_PTRS = (0x3E901F04, 0x3E901F18, 0x3E901F08)  # index 2 is the pop's stats object, not an exercised RX ring
POOL_PTR, DIAG, FAILED, FILLED = 0x3E902AB8, 0x3E904640, 0x3E9046D4, 0x3E9046DC
ID_HEAD, SELECTOR = 0x3E901BB4, 0x3E901BB8
PORT, RX_MMIO, DOORBELL = 0x1EC03000, 0x1FB50000, 0x1FB50908
TAB, RINGS, STACK, END = 0x46200000, 0xA5812000, 0x46400000, 0x46510000
POOL, SP = 0x93000000, STACK + 0xFC0
INDICES, HEADS = (7, 0x3FF), (3, 127)
STATS = (RAM + 0x3000, RAM + 0x3200, RAM + 0x3400)
STAT_FIELDS = (0x104, 0x50, 0x54)
LENGTH, CAPACITY, STRIDE = 64, 1024, 0x20


class TraceError(ValueError):
    pass


def need(ok, detail):
    if not ok:
        raise TraceError(detail)


def sx(x, bits):
    return (x ^ (1 << (bits - 1))) - (1 << (bits - 1))


def decode(pc, raw):
    """Small RV32I/C decoder for the pinned facts. Tuple starts with size, mnemonic."""
    w = int.from_bytes(raw, "little")
    rd = (w >> 7) & 31
    if len(raw) == 2 and w & 3 != 3:
        if rd and w & 0xF07F in (0x8002, 0x9002):
            return 2, ("c.jalr" if w & 0x1000 else "c.jr"), rd
        if rd and w & 0xF003 == 0x9002 and (w >> 2) & 31:
            return 2, "c.add", rd, (w >> 2) & 31
        if w & 0xE003 == 0x4001:
            return 2, "c.li", rd, sx(((w >> 2) & 31) | ((w >> 7) & 32), 6)
        if w & 0xE003 in (0xC001, 0xE001):
            off = ((w >> 4) & 0x100) | ((w << 3) & 0x20) | ((w >> 7) & 0x18)
            off |= ((w << 1) & 0xC0) | ((w >> 2) & 0x06)
            return 2, ("c.bnez" if w & 0x2000 else "c.beqz"), 8 + ((w >> 7) & 7), (pc + sx(off, 9)) & 0xFFFFFFFF
    elif len(raw) == 4 and w & 3 == 3 and w & 31 != 31:
        op, f3, r1, r2 = w & 127, (w >> 12) & 7, (w >> 15) & 31, (w >> 20) & 31
        imm = sx(w >> 20, 12)
        if op == 0x6F:
            off = ((w >> 11) & 0x100000) | (w & 0xFF000) | ((w >> 9) & 0x800) | ((w >> 20) & 0x7FE)
            return 4, "jal", rd, (pc + sx(off, 21)) & 0xFFFFFFFF
        if op == 0x63 and f3 in (0, 1, 5):
            off = ((w >> 19) & 0x1000) | ((w << 4) & 0x800) | ((w >> 20) & 0x7E0) | ((w >> 7) & 0x1E)
            return 4, {0: "beq", 1: "bne", 5: "bge"}[f3], r1, r2, (pc + sx(off, 13)) & 0xFFFFFFFF
        if op in (0x17, 0x37):
            return 4, ("auipc" if op == 0x17 else "lui"), rd, w & 0xFFFFF000
        if op == 0x13 and f3 in (0, 7):
            return 4, ("addi" if f3 == 0 else "andi"), rd, r1, imm
        if op == 0x13 and f3 == 1 and w >> 25 == 0:
            return 4, "slli", rd, r1, r2
        if op == 0x33 and f3 == 0 and w >> 25 == 0:
            return 4, "add", rd, r1, r2
        if op == 0x03 and f3 == 2:
            return 4, "lw", rd, r1, imm
        if op == 0x73 and f3 == 2:
            return 4, "csrrs", rd, w >> 20, r1
    raise TraceError(f"Unsupported instruction at {pc:#010x}")


@dataclass(frozen=True)
class Image:
    role: str
    code: bytes

    def __post_init__(self):
        need(self.role in CODE_SHA and isinstance(self.code, bytes), "Expected a named raw CODE image")
        need(hashlib.sha256(self.code).hexdigest() == CODE_SHA[self.role], f"{self.role}: full CODE SHA-256 mismatch")

    @classmethod
    def load(cls, role, path):
        return cls(role, Path(path).read_bytes())

    def insn(self, pc):
        off = pc - BASE
        need(pc % 2 == 0 and 0 <= off <= len(self.code) - 2, f"CODE coverage at {pc:#x}")
        lo = self.code[off:off + 2]
        n = 4 if lo[0] & 3 == 3 else 2
        need(off + n <= len(self.code), f"Truncated instruction at {pc:#x}")
        return decode(pc, self.code[off:off + n])


def inspect(image):
    def pin(pc, *expected):
        got = image.insn(pc)
        need(got == expected, f"{image.role}:{pc:#010x}: {got} != {expected}")

    def pair(pc, rd, address):
        hi, lo = image.insn(pc), image.insn(pc + 4)
        need(hi[:3] == (4, "auipc", rd) and lo[:4] == (4, "addi", rd, rd), f"Address pair at {pc:#x}")
        need((pc + hi[3] + lo[4]) & 0xFFFFFFFF == address, f"Address literal at {pc:#x}")

    for site, target, link in (*CALLS.values(), (0x8400A0E0, POP, 0x8400A0E4)):
        pin(site, link - site, "jal", 1, target)
    for pc in (0x84004CB2, 0x84004CCA, 0x84009F12):
        pin(pc, 2, "c.jr", 1)
    for pc, expected in {
        ENTRY: (4, "slli", 14, 10, 2),
        0x84009DA8: (4, "addi", 15, 3, 0x3D4),
        0x84009DAE: (2, "c.add", 15, 14),
        0x84009DB2: (4, "lw", 27, 15, 0),
        0x84009DBE: (2, "c.add", 15, 14),
        0x84009DE8: (4, "lw", 20, 15, 0),
        0x84009DF2: (4, "andi", 24, 10, 0xFF),
        0x84009DF6: (4, "lui", 23, 0x1FB51000),
        0x84009DFA: (4, "slli", 15, 24, 4),
        0x84009DFE: (4, "addi", 23, 23, -0x6F8),
        0x84009E1A: (4, "andi", 9, 10, 0xFF),
        0x84009E26: (4, "slli", 13, 27, 5),
        0x84009E2A: (4, "add", 26, 20, 13),
        0x84009E2E: (4, "lw", 25, 26, 4),
        OWN_BRANCH: (4, "bge", 25, 0, 0x84009FA4),
        0x84009E40: (4, "beq", 9, 15, 0x84009E56),
        0x84009E4C: (2, "c.beqz", 9, 0x84009E56),
        POP_LINK: (2, "c.li", 12, -1),
        POP_BRANCH: (4, "beq", 10, 12, 0x84009F18),
        POP: (4, "csrrs", 12, 0xF14, 0),
        ID_BRANCH: (4, "beq", 14, 13, 0x84004CB4),
        0x8400A0E4: (4, "slli", 15, 10, 11),
        0x8400A0E8: (4, "bne", 10, 9, 0x8400A098),
    }.items():
        pin(pc, *expected)
    pair(0x84009DB6, 15, RING_PTRS)
    for pc, addr in zip((0x84009E44, 0x84009E38, 0x84009E4E), STATS_PTRS):
        pair(pc, 8, addr)
    pair(0x84009E58, 21, POOL_PTR)
    w20 = None
    if image.role == "W22_PARENT":
        setup, site = 0x84055BF2, 0x84055C32
        pin(setup, 4, "addi", 25, 18, -1002)
        pin(site, 2, "c.jalr", 25)
        s2 = 0x84005000  # incoming value from s1, not inferred from the ADDI
        target = (s2 + image.insn(setup)[4]) & 0xFFFFFFFE
        need(target == POP and site + image.insn(site)[0] == 0x84055C34, "W20 target/link")
        w20 = {"setup": setup, "incoming_s2": s2, "call": (site, target, 0x84055C34)}
    return {"sha256": CODE_SHA[image.role], "runtime_entry": ENTRY, "calls": CALLS.copy(),
            "native_startup": (STARTUP, 0x8400A0E0, POP, 0x8400A0E4), "w20_source_startup": w20}


@dataclass(frozen=True)
class Case:
    ring: int
    owned: bool
    empty: bool = False
    stop_at_pop_return: bool = False
    diagnostic: bool = False
    hart: int = 7
    readback: int = 0xF0C33017

    def __post_init__(self):
        need(self.ring in (0, 1), "Only the two populated RX rings are in scope")
        need(self.owned or not (self.empty or self.stop_at_pop_return), "Pop requires an owned descriptor")
        need(not (self.owned and self.diagnostic), "Diagnostic fixture is no-descriptor only")
        need(0 <= self.hart <= 255 and 0 <= self.readback <= 0xFFFFFFFF, "Invalid read-only input")


def classify(pcs):
    def edge(branch, yes, no, names):
        successors = [b for a, b in zip(pcs, pcs[1:]) if a == branch]
        if not successors:
            need(branch not in pcs, f"Branch not retired at {branch:#x}")
            return "not-reached"
        need(len(successors) == 1 and successors[0] in (yes, no), f"Unexpected edge at {branch:#x}")
        return names[0 if successors[0] == yes else 1]
    return {
        "descriptor": edge(OWN_BRANCH, 0x84009FA4, 0x84009E36, ("no-descriptor", "owned")),
        "id_ring": edge(ID_BRANCH, 0x84004CB4, 0x84004C7C, ("empty", "ticket")),
        "pop_result": edge(POP_BRANCH, 0x84009F18, 0x84009E7E, ("minus-one", "non-sentinel")),
    }


def run(image, case):
    """Run one native invocation. Unexecuted helper entries and pop-return are stop points."""
    inspect(image)
    from unicorn import (Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_PROT_EXEC, UC_PROT_READ,
                         UC_PROT_WRITE, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ)
    from unicorn import riscv_const as rv

    u = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
    regs = tuple(getattr(rv, f"UC_RISCV_REG_X{i}") for i in range(32))
    pc_reg = rv.UC_RISCV_REG_PC
    reg = lambda i: u.reg_read(regs[i]) & 0xFFFFFFFF
    u.mem_map(BASE, (len(image.code) + 0xFFF) & ~0xFFF, UC_PROT_READ | UC_PROT_EXEC)
    u.mem_write(BASE, image.code)
    u.mem_map(END, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
    for addr, size in ((RAM, 0x5000), (PORT, 0x1000), (RX_MMIO, 0x1000), (TAB, 0x1000),
                       (RINGS, 2 * CAPACITY * STRIDE), (STACK, 0x1000)):
        u.mem_map(addr, size, UC_PROT_READ | UC_PROT_WRITE)

    def put(a, v, n=4):
        u.mem_write(a, v.to_bytes(n, "little"))

    def get(a, n=4):
        return int.from_bytes(u.mem_read(a, n), "little")

    r = case.ring
    head = HEADS[r]
    next_head = (head + 1) % 128
    selector = (0xA3, 0xBF)[r]
    put(ID_HEAD, head, 2)
    put(SELECTOR, selector)
    put(GP - 0x7E8, 128)
    put(GP + 0x7DC, TAB)
    put(GP + 0x7EC, next_head if case.empty else (next_head + 1) % 128, 2)
    u.mem_write(TAB, struct.pack("<128H", *range(0x120, 0x1A0)))
    put(PORT | ((selector & 31) * 4), case.readback)
    put(POOL_PTR, POOL)
    put(DIAG, int(case.diagnostic))
    for p, obj in zip(STATS_PTRS, STATS):
        put(p, obj)
    rings = bytearray(2 * CAPACITY * STRIDE)
    for q, index in enumerate(INDICES):
        put(CURSORS + 4 * q, index)
        put(RING_PTRS + 4 * q, RINGS + q * CAPACITY * STRIDE)
        put(DOORBELL + 16 * q, (index - 1) % CAPACITY)
        for i in range(CAPACITY):
            k = q * CAPACITY + i
            ready = i == index and (case.owned if q == r else not case.owned)
            flags = 0x80000000 | LENGTH if ready else 0x800
            # Distinct live IDs, disjoint from the free-ID window above. No
            # payload is accessed: the next helper is an unexecuted boundary.
            word8 = ((POOL + (0x400 + k) * 0x800) & 0x3FFFFFFF) | 0x80000000
            struct.pack_into("<II", rings, k * STRIDE + 4, flags, word8)
    u.mem_write(RINGS, bytes(rings))
    desc = RINGS + (r * CAPACITY + INDICES[r]) * STRIDE
    for i in range(1, 32):
        u.reg_write(regs[i], 0x1BEB0010 + 17 * i)
    for i, value in ((1, END), (2, SP), (3, GP), (10, r), (11, 1)):
        u.reg_write(regs[i], value)
    saved = (1, 2, 3, 4, 8, 9, *range(18, 28))
    initial_abi = tuple(reg(i) for i in saved)
    pcs, accesses, calls, csrs = [], [], [], []
    stop, pop = None, None
    by_site = {c[0]: (name, *c) for name, c in CALLS.items()}
    targets = {c[1] for c in CALLS.values()}

    def step(vm, pc, size, _):
        nonlocal stop, pop
        if pc == END:  # neither the sentinel nor any helper body is executed
            vm.emu_stop()
            return
        prev = pcs[-1] if pcs else None
        pcs.append(pc)
        if pc in targets:
            call = by_site.get(prev)
            need(call is not None and pc == call[2] and reg(1) == call[3], f"Call or link mismatch at {pc:#x}")
            name, site, target, ra = call
            calls.append({"name": name, "site": site, "target": target, "ra": ra,
                          "args": tuple(reg(i) for i in range(10, 15)), "sp": reg(2)})
            if pc != POP:
                stop = name + "-entry"
                vm.emu_stop()
                return
        need(ENTRY <= pc < STARTUP or POP <= pc < POP_END, f"Out-of-scope PC {pc:#x}")
        if pc == POP:
            need(size == 4 and not csrs, "Expected one pinned mhartid read")
            csrs.append((pc, 0xF14, case.hart))
            vm.reg_write(regs[12], case.hart)
            vm.reg_write(pc_reg, pc + 4)
        elif pc == POP_LINK:
            need(pop is None and prev in (0x84004CB2, 0x84004CCA) and reg(1) == pc, "Missing native pop return")
            pop = {"from": prev, "pc": pc, "ra": reg(1), "a0": reg(10), "a2": reg(12), "sp": reg(2)}
            if case.stop_at_pop_return:
                stop = "pop-return"
                vm.emu_stop()

    def memory(_vm, op, addr, n, value, _):
        if not STACK <= addr < STACK + 0x1000:
            read = op == UC_MEM_READ
            accesses.append((pcs[-1], "r" if read else "w", addr, n,
                             get(addr, n) if read else value & ((1 << (8 * n)) - 1)))

    u.hook_add(UC_HOOK_CODE, step)
    u.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, memory)
    u.emu_start(ENTRY, END, count=512)
    pc = u.reg_read(pc_reg)
    if pc == END and stop is None:
        need(pcs and pcs[-1] == 0x84009F12 and tuple(reg(i) for i in saved) == initial_abi, "Top-level return or ABI mismatch")
        stop = "returned"
    else:
        need(stop is not None and pcs[-1] == pc, f"Did not reach a supported boundary: PC={pc:#x}")
    return {"stop": stop, "pc": pc, "a0": reg(10), "pcs": pcs, "branches": classify(pcs),
            "calls": calls, "pop": pop, "csr": csrs, "mem": accesses, "desc": desc,
            "after": {"desc_words": (get(desc + 4), get(desc + 8)),
                      "cursors": tuple(get(CURSORS + 4 * q) for q in (0, 1)),
                      "doorbells": tuple(get(DOORBELL + 16 * q) for q in (0, 1)),
                      "id_head": get(ID_HEAD, 2), "id_count": get(GP + 0x7F0),
                      "failed": get(FAILED), "filled": get(FILLED),
                      "stats": tuple(tuple(get(obj + off) for off in STAT_FIELDS) for obj in STATS)}}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("role", choices=CODE_SHA)
    p.add_argument("--image", help="raw CODE path; default is the selected role's environment variable")
    p.add_argument("--case", choices=("no-descriptor", "owned", "empty", "pop-return", "empty-return", "diagnostic"))
    p.add_argument("--ring", type=int, choices=(0, 1), default=0)
    a = p.parse_args()
    path = a.image or os.environ.get(a.role)
    if not path:
        p.error(f"Set {a.role} or pass --image")
    image = Image.load(a.role, path)
    report = inspect(image)
    if a.case:
        case = Case(a.ring, a.case not in ("no-descriptor", "diagnostic"),
                    a.case in ("empty", "empty-return"), a.case in ("pop-return", "empty-return"),
                    a.case == "diagnostic")
        report.update(case=asdict(case), trace=run(image, case))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
