"""Independent, offline RV32 observations of the W22, TX7 and FULL writer edges."""
import argparse
from dataclasses import dataclass, field
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import struct


BASE = 0x84000000
PINS = {
    "W23_PARENT": "e9ca8ede0b929cd86617392c7fcecf0fddebf25596352abc0682759168069d54",
    "W23_TX7": "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
    "W23_FULL": "55b5e9ad759c7b4b0b8af32e8ff560b41c0726207d06614baf92d5c4c13500ac",
}
ELF_PIN = "f9aceb0bcd40b19afa9bb52a0ad98f3bba58cdec3144f35fc8863dc040eaf62e"
RX, RX_END, RX_RET = 0x84009da4, 0x84009fc8, 0x84009f12
POP, POP_END, LOGGER = 0x84004c16, 0x84004ccc, 0x840048f4
NATIVE, NATIVE_END, C_WRITER, C_END = 0x8400f1ea, 0x8400f528, 0x84057400, 0x84057602
PUB, C_PUB = 0x8400f1b4, 0x84057200
POP_SITE, WRITER_SITE, BATCH, TAIL = 0x84009e74, 0x84009eb6, 0x84009f58, 0x84009f9e
RODATA, RO_END = 0x84057604, 0x8405763c
ELF_SECTIONS = {
    ".forward_call": (WRITER_SITE, 4, "db0f81c817841e6f94e8990896bd9b05ffb60d52ccb2188db67a749121cc1e02"),
    ".forward_text": (C_WRITER, C_END - C_WRITER, "731638c0390dbcb90779d3ebf1a59b2260e9e1fb07f4597f3365e32b679fb3ae"),
    ".forward_constants": (RODATA, RO_END - RODATA, "1f2b3613bbfd229818df17b36a58f4509d5e508d81a9e654d02b1e2eb0ec3793"),
}
U32 = 0xffffffff
ABI = (2, 3, 4, 8, 9, *range(18, 28))  # sp, gp, tp, s0..s11


class CheckError(RuntimeError):
    pass


def need(condition, message):
    if not condition:
        raise CheckError(message)


def sha(blob):
    return sha256(blob).hexdigest()


def sx(value, bits):
    return (value ^ (1 << (bits - 1))) - (1 << (bits - 1))


def jal_target(pc, word):
    need(word & 0xfff == 0x0ef, f"expected JAL ra at {pc:#x}")
    offset = ((word >> 31) << 20) | (word & 0xff000) | ((word >> 9) & 0x800) | ((word >> 20) & 0x7fe)
    return (pc + sx(offset, 21)) & U32


def load_op(insn):
    """Return (rd, base register, displacement, width) for an RV32 data load.

    Called both before selected instructions and to identify the destination of
    loads caught by Unicorn. Values are obtained from rd *after* execution.
    """
    if insn & 3 != 3:
        sub = insn & 0xe003
        if sub == 0x4000:  # C.LW
            offset = ((insn >> 7) & 0x38) | ((insn >> 4) & 0x04) | ((insn << 1) & 0x40)
            return 8 + ((insn >> 2) & 7), 8 + ((insn >> 7) & 7), offset, 4
        if sub == 0x4002:  # C.LWSP
            offset = ((insn >> 7) & 0x20) | ((insn >> 2) & 0x1c) | ((insn << 4) & 0xc0)
            return (insn >> 7) & 31, 2, offset, 4
        return None
    rd, base = (insn >> 7) & 31, (insn >> 15) & 31
    width = {0: 1, 1: 2, 2: 4, 4: 1, 5: 2}.get((insn >> 12) & 7)
    if insn & 127 == 3 and width:
        return rd, base, sx(insn >> 20, 12), width
    if insn & 127 == 0x2f and (insn >> 12) & 7 == 2 and insn >> 27 != 3:
        return rd, base, 0, 4  # LR.W / AMO.W returns the loaded old word
    return None


@dataclass(frozen=True)
class Image:
    role: str
    code: bytes = field(repr=False)
    elf: bytes = field(default=b"", repr=False)
    digest: str = field(init=False)

    def __post_init__(self):
        need(self.role in PINS and isinstance(self.code, bytes), "expected a named full CODE input")
        digest = sha(self.code)
        need(digest == PINS[self.role], f"{self.role}: whole CODE SHA-256 mismatch ({digest})")
        object.__setattr__(self, "digest", digest)
        if self.full:
            need(isinstance(self.elf, bytes) and sha(self.elf) == ELF_PIN, "W23_FULL_ELF: whole SHA-256 mismatch")
            from elftools.elf.elffile import ELFFile

            elf = ELFFile(BytesIO(self.elf))
            need(elf.elfclass == 32 and elf.little_endian and elf["e_machine"] == "EM_RISCV", "not a little-endian RV32 ELF")
            for name, (address, length, digest) in ELF_SECTIONS.items():
                sec = elf.get_section_by_name(name)
                need(sec is not None and (sec["sh_addr"], sec["sh_size"]) == (address, length), f"wrong {name} extent")
                need(sec["sh_flags"] & 2 and not sec["sh_flags"] & 1, f"{name} must be loaded and read-only")
                need(name == ".forward_constants" or sec["sh_flags"] & 4, f"{name} is not executable")
                data = sec.data()
                need(sha(data) == digest and data == self.region(address, address + length), f"CODE/ELF {name} mismatch")
            need(sha(self.region(C_PUB, C_PUB + 48)) == "55fd8ef517d81ace825169f8dc2a8b3bb4189558a692bdc0fd2c0c5b6112058c", "FULL publisher bytes differ")
        else:
            need(not self.elf, "no companion ELF for native CODE")
        for site, (_, lo, _, _) in self.edges().items():
            need(jal_target(site, self.word(site, 4)) == lo, f"{self.role}: wrong JAL target at {site:#x}")
        need(self.word(POP, 4) == 0xf1402673 and self.word(RX_RET, 2) == 0x8082, "unexpected CSR/outer return site")

    @property
    def full(self):
        return self.role == "W23_FULL"

    def edges(self):
        p, pend = (C_PUB, C_PUB + 48) if self.full else (PUB, NATIVE)
        f, fend = (C_WRITER, C_END) if self.full else (NATIVE, NATIVE_END)
        return {POP_SITE: ("pop", POP, POP_END, 0), WRITER_SITE: ("writer", f, fend, 5),
                BATCH: ("publish", p, pend, 2), TAIL: ("publish", p, pend, 2)}

    def region(self, lo, hi):
        need(BASE <= lo < hi <= BASE + len(self.code), "address not backed by pinned CODE")
        return self.code[lo - BASE:hi - BASE]

    def word(self, pc, length):
        return int.from_bytes(self.region(pc, pc + length), "little")


def load_image(role):
    path = os.environ.get(role) or (os.environ.get("W23_FULL_CODE") if role == "W23_FULL" else None)
    need(path, f"set {role} to the local full CODE file")
    elf = b""
    if role == "W23_FULL":
        elf_path = os.environ.get("W23_FULL_ELF")
        need(elf_path, "set W23_FULL_ELF to the local linked ELF")
        elf = Path(elf_path).read_bytes()
    return Image(role, Path(path).read_bytes(), elf)


# Standalone storage only. None of these guest addresses is a host pointer.
RAM, GP = 0x3e900000, 0x3e9013a8
SRC, TABLE, STACK, END = 0x46000000, 0x46200000, 0x46400000, 0x46510000
OUT, HDR, PORT = (0x46600000, 0x46610000), (0x46800000, 0x46900000), (0x47a00000, 0x47a01000)
SP = STACK + 0x3e00
BAND_BYTE = SP - 0x70 + 0x2b
POOL, LOCK, RXREG = 0x93000000, 0x1ec03000, 0x1fb50908
CUR, OUT_PTR, HDR_PTR, PORT_PTR = (0x3e903978, 0x3e9021f4), (0x3e9021ec, 0x3e90459c), (0x3e901f38, 0x3e902abc), (0x3e904700, 0x3e9046fc)
LIMITS = (512, 1024)
RX_CUR, RX_PTR = GP + 0x3d4, RAM + 0x1f28
STAT, STAT_PTR = (RAM + 0x3000, RAM + 0x3200, RAM + 0x3400), (RAM + 0x1f04, RAM + 0x1f18, RAM + 0x1f08)
POOL_PTR, WAIT_BYTE = RAM + 0x2ab8, RAM + 0x46f5
LOG_FMT = (0x8401ce74, 0x8401ce98)
ID_CUR, ID_START, ID_LIMIT, FIRST_FREE_ID = RAM + 0x1bb4, 250, 256, 4096
AVAIL, QUEUED, REARM = 0x80000000, 0x40800000, 0x800
HART = 2
RANGES = {RAM: 0x6000, SRC: 0x10000, TABLE: 0x1000, STACK: 0x4000,
          LOCK: 0x1000, RXREG & ~4095: 0x1000, PORT[0]: 0x2000,
          **{a: 16 * n for a, n in zip(OUT, LIMITS)}, **{a: 128 * n for a, n in zip(HDR, LIMITS)}}


@dataclass(frozen=True)
class Scene:
    rx: int
    band: int
    head: int
    slot: int
    packets: int
    profile: int
    mode: str = "normal"

    def outgoing(self, k):
        i = (self.slot + k) % LIMITS[self.band]
        j = (i + 1) % LIMITS[self.band]
        return i, OUT[self.band] + 16 * i, OUT[self.band] + 16 * j, HDR[self.band] + 128 * i

    def incoming(self, k):
        i = (self.head + k) % 1024
        old_id = self.rx * 1024 + i
        length, field, queue, top = PROFILES[(self.profile + k) % len(PROFILES)]
        m0 = (queue << 26) | (self.band << 25) | (field << 14) | 9
        m2 = (top << 24) | 0x12345
        return SRC + 32 * old_id, old_id, POOL + 2048 * old_id, length, m0, m2

    def withheld(self):
        _, here, ahead, _ = self.outgoing(0)
        return {"current-offer": here + 4, "next-offer": ahead + 4, "next-pending": ahead + 4}.get(self.mode)


PROFILES = ((68, 0x7ff, 15, 0xc2), (1530, 0, 0, 1), (256, 0x42, 2, 0x7f),
            (1401, 0x3a5, 8, 0x80), (1024, 1, 7, 0xff))
SCENES = {
    "band0-normal": Scene(1, 0, 31, 37, 3, 0),
    "band1-normal": Scene(0, 1, 91, 293, 2, 2),
    "band0-wrap-batch": Scene(1, 0, 1019, 509, 9, 1),
    "band1-wrap": Scene(0, 1, 1023, 1023, 2, 3),
    "current-offer": Scene(0, 1, 27, 111, 1, 0, "current-offer"),
    "lookahead-offer": Scene(1, 0, 1023, 511, 1, 1, "next-offer"),
    "lookahead-pending": Scene(1, 0, 1023, 511, 1, 1, "next-pending"),
    "readback-frontier": Scene(0, 1, 1023, 1023, 1, 2, "readback-pending"),
}


def install_word(storage, addr, value, width=4):
    for lo, data in storage.items():
        if lo <= addr and addr + width <= lo + len(data):
            data[addr - lo:addr - lo + width] = value.to_bytes(width, "little")
            return
    raise CheckError(f"fixture/oracle address outside storage: {addr:#x}")


def fixture(s):
    state = {a: bytearray(n) for a, n in RANGES.items() if a != STACK}

    def put(a, v, n=4):
        install_word(state, a, v, n)

    state[SRC][:] = b"\x73" * RANGES[SRC]
    for k in range(2048):
        struct.pack_into("<II", state[SRC], 32 * k + 4, REARM, POOL + k * 2048)
    for k in range(s.packets):
        src, _, _, length, m0, m2 = s.incoming(k)
        for off, v in ((4, AVAIL | length), (16, m0), (24, m2)):
            put(src + off, v)
    for b, size in enumerate(LIMITS):
        state[OUT[b]][:] = b"\x49" * RANGES[OUT[b]]
        state[HDR[b]][:] = b"\xa5" * RANGES[HDR[b]]
        for j in range(size):
            struct.pack_into("<I", state[OUT[b]], j * 16 + 4, AVAIL)
        i = s.slot if s.band == b else 61 + b
        r = s.head if s.rx == b else 21 + b
        for a, v in ((OUT_PTR[b], OUT[b]), (HDR_PTR[b], HDR[b]), (PORT_PTR[b], PORT[b]),
                     (PORT[b] + 8, i), (PORT[b] + 12, 77 + b), (RXREG + 16 * b, (r - 1) % 1024),
                     (RX_PTR + 4 * b, SRC + 0x8000 * b), (RX_CUR + 4 * b, r)):
            put(a, v)
        put(CUR[b], i, 2)
    for a, v in zip(STAT_PTR, STAT):
        put(a, v)
    for a, v, n in ((POOL_PTR, POOL, 4), (ID_CUR, ID_START, 2), (RAM + 0x1bb8, 0x93, 4),
                    (GP - 0x7e8, ID_LIMIT, 4), (GP + 0x7dc, TABLE, 4),
                    (GP + 0x7ec, (ID_START + s.packets + 2) % ID_LIMIT, 2), (LOCK + 19 * 4, 0x10200, 4)):
        put(a, v, n)
    for k in range(ID_LIMIT):
        struct.pack_into("<H", state[TABLE], 2 * k, FIRST_FREE_ID + k)
    if s.withheld() is not None:
        put(s.withheld(), QUEUED)
    # WAIT_BYTE/diagnostic state is ordinary zero-initialized fixture storage.
    # No callback writes a global flag, lock, cursor, IRQ or completion value.
    return state


@dataclass
class Edge:
    label: str
    site: int
    entry: int
    limit: int
    args: tuple
    saved: tuple
    number: int
    first: int
    entered: bool = False
    last: int = None
    ret_pc: int = None
    returned: int = None
    restored: tuple = None

    @property
    def link(self):
        return self.site + 4


@dataclass(frozen=True)
class Observation:
    role: str
    events: tuple   # (actual PC, normalized event); PC differs by implementation
    edges: tuple
    state: dict = field(repr=False)
    stop_pc: int
    return_a0: int
    frontier: tuple
    countdown: int

    @property
    def ordered(self):
        return tuple(e for _, e in self.events)


def observe(image, scene_name):
    """Run the pinned bytes from the public 9da4 entry; never enter a wait mid-body."""
    from unicorn import (Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC,
                         UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ)
    from unicorn import riscv_const as rv

    need(isinstance(image, Image), "observe requires a checked Image")
    s = SCENES[scene_name]
    reg_ids = [getattr(rv, f"UC_RISCV_REG_X{k}") for k in range(32)]
    vm = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
    vm.mem_map(BASE, (len(image.code) + 4095) & ~4095, UC_PROT_READ | UC_PROT_EXEC)
    vm.mem_write(BASE, image.code)
    need(bytes(vm.mem_read(BASE, len(image.code))) == image.code, "mapped CODE differs from pinned bytes")
    for address, length in RANGES.items():
        vm.mem_map(address, length, UC_PROT_READ | UC_PROT_WRITE)
    vm.mem_map(END, 4096, UC_PROT_READ | UC_PROT_EXEC)
    for a, data in fixture(s).items():
        vm.mem_write(a, bytes(data))

    def reg(k):
        return vm.reg_read(reg_ids[k]) & U32

    def abi():
        return tuple(reg(k) for k in ABI)

    for k in range(1, 32):
        vm.reg_write(reg_ids[k], 0x123a0010 + k * 17)
    for k, v in ((1, END), (2, SP), (3, GP), (10, s.rx), (11, s.packets)):
        vm.reg_write(reg_ids[k], v)
    root = abi()
    routes = image.edges()
    links = {p + 4 for p in routes}
    events, edges, mem = [], [], []
    insns, load_cache = {}, {}
    pc, size = None, 0
    frame, frontier = None, None
    writer_number = 0
    targets, granted = (), set()
    offered, busy, owner_written, echo = False, False, False, False
    countdown, scratch_site = 0, None

    def log(*event):
        events.append((pc, event))

    def insn_at(p):
        if p not in insns:
            half = image.word(p, 2)
            insns[p] = (half, 2) if half & 3 != 3 else (image.word(p, 4), 4)
        return insns[p]

    def decoded_load():
        if pc not in load_cache:
            load_cache[pc] = load_op(insn_at(pc)[0])
        return load_cache[pc]

    def effective(load):
        return (reg(load[1]) + load[2]) & U32

    def finish_memory():
        # Called at the next instruction boundary, before any register callback.
        # No vm.mem_read here: status and readback are the CPU's own loaded values.
        nonlocal busy, owner_written, echo
        for label, direction, address, width, payload in mem:
            mask = (1 << (8 * width)) - 1
            v = (reg(payload) if direction == "r" else payload) & mask
            log(label, direction, address, width, v)
            if label == "writer" and address in targets:
                need(width == 4, "status access must be one word")
                if direction == "w":
                    need(address == targets[0] and v == QUEUED and not owner_written, "unexpected ownership write")
                    owner_written = True
                elif address == targets[0] and owner_written:
                    need(v == QUEUED, "unexpected model echo after the ownership store")
                    echo = True
                elif v & AVAIL:
                    granted.add(address)
                else:
                    need(frame.number == 0 and address == s.withheld() and v == QUEUED and not busy,
                         "unknown/unavailable status outside the named schedule")
                    busy = True
        mem.clear()

    def pending(which, address):
        nonlocal frontier
        frontier = (which, address, 4)
        log("frontier", *frontier)
        vm.emu_stop()  # Do not execute this load, return, or resume this VM.

    def read_gate():
        nonlocal offered
        load = decoded_load()
        if not load or load[3] != 4:
            return
        address = effective(load)
        if s.mode == "readback-pending" and owner_written and address == targets[0]:
            need(not echo and granted == set(targets), "not the first readback on an available slot")
            pending("readback", address)
        elif address == s.withheld() and busy and not offered and not owner_written:
            need(countdown == 10000, "re-poll reached without the real countdown")
            if s.mode == "next-pending":
                pending("next", address)
            else:
                need(s.mode in ("current-offer", "next-offer"), "unauthorized slot offer")
                # External fixture offer: an entry withheld before invocation,
                # not a release of an entry published by this CPU or a completion.
                vm.mem_write(address, AVAIL.to_bytes(4, "little"))
                offered = True
                log("model", "offer", address, 4, AVAIL)

    def on_code(_vm, address, _width, _):
        nonlocal pc, size, frame, writer_number, targets, granted, owner_written, echo
        finish_memory()
        prev, prev_size = pc, size
        if address == END:
            need(prev == RX_RET and frame is None, "unexpected stop entry")
            vm.emu_stop()
            return
        pc, size = address, insn_at(address)[1]
        if pc in links:
            need(frame is not None and frame.entered and frame.link == pc and reg(1) == pc, "unexpected caller link")
            need(frame.entry <= prev < frame.limit and image.word(prev, prev_size) in (0x8082, 0x8067), "callee did not execute RET")
            frame.last, frame.ret_pc, frame.returned, frame.restored = len(events), prev, reg(10), abi()
            need(frame.saved == frame.restored, f"{frame.label}: ABI registers changed")
            log("return", frame.label, pc, frame.returned if frame.label != "publish" else None)
            frame = None
        if frame is None:
            need(RX <= pc < RX_END, f"unexpected execution outside caller: {pc:#x}")
            if pc in routes:
                label, entry, limit, argc = routes[pc]
                args = tuple(reg(k) for k in range(10, 10 + argc))
                log("call", label, pc, pc + 4, args)
                frame = Edge(label, pc, entry, limit, args, abi(), writer_number, len(events))
                edges.append(frame)
                need(frame.saved[0] == SP - 0x70 and not frame.saved[0] & 15, "incorrect caller frame/alignment")
                if label == "writer":
                    need(writer_number < s.packets, "too many forwards")
                    _, current, ahead, _ = s.outgoing(writer_number)
                    targets = (current + 4, ahead + 4)
                    granted, owner_written, echo = set(), False, False
                    writer_number += 1
            return
        if not frame.entered:
            need(pc == frame.entry and prev == frame.site and reg(1) == frame.link and abi() == frame.saved,
                 "callee entry did not come from its attested JAL")
            need(tuple(reg(k) for k in range(10, 10 + len(frame.args))) == frame.args, "arguments changed across JAL")
            frame.entered = True
            if frame.label == "pop":
                # Model only the read-only mhartid input at the pinned CSRR.
                log("model", "hart", HART)
                vm.reg_write(reg_ids[12], HART)
                vm.reg_write(rv.UC_RISCV_REG_PC, pc + 4)
                return
        if pc == LOGGER:
            need(frame.label == "writer" and s.mode == "current-offer" and busy and not offered and
                 frame.entry <= prev < frame.limit and reg(1) == prev + prev_size, "unmodeled logger entry")
            args = tuple(reg(k) for k in (10, 11, 12))
            need(args == (LOG_FMT[s.band], s.slot, 77 + s.band), "diagnostic arguments differ")
            log("model", "diagnostic", *args)
            # Unused logger result; no device services or memory effects.
            vm.reg_write(reg_ids[10], 0)
            vm.reg_write(rv.UC_RISCV_REG_PC, reg(1))
            return
        need(frame.entry <= pc and pc + size <= frame.limit, f"escaped {frame.label} body at {pc:#x}")
        if frame.label == "writer" and frame.number == 0 and s.mode != "normal":
            read_gate()

    def on_mem(_vm, access, address, width, value, _):
        nonlocal countdown, scratch_site
        need(frontier is None, "an instruction issued memory at or beyond the cut")
        is_read = access == UC_MEM_READ
        label = frame.label if frame else "rx"
        if STACK <= address < STACK + RANGES[STACK]:
            if not address <= BAND_BYTE < address + width:
                ceiling = SP if frame is None else frame.saved[0]
                need(reg(2) <= address and address + width <= ceiling, "non-private access omitted as stack")
                if not is_read and label == "writer" and busy and not offered:
                    key, word = (pc, address), value & U32
                    if width == 4 and (word == 9999 or key == scratch_site):
                        need(key == (scratch_site or key) and word == 9999 - countdown, "wrong wait countdown store")
                        scratch_site = key
                        countdown += 1
                return
            need(address == BAND_BYTE and width == 1 and label in ("rx", "writer"), "invalid caller band-byte access")
        elif BASE <= address < BASE + len(image.code):
            need(image.full and label == "writer" and is_read and RODATA <= address and address + width <= RO_END,
                 "unexpected CODE-as-data access")
            return
        need(width in (1, 2, 4) and not address % width, "mis-sized/unaligned external access")
        if is_read:
            load = decoded_load()
            need(load and load[0] and load[3] == width and effective(load) == address, f"cannot account for CPU load at {pc:#x}")
            mem.append((label, "r", address, width, load[0]))
        else:
            if label == "writer" and any(a <= address < a + RANGES[a] for a in (*OUT, *HDR)):
                need(granted == set(targets), "writer attempted output before both positive availability observations")
            if label == "writer" and address in CUR:
                need(echo, "cursor write without a retired status readback")
            mem.append((label, "w", address, width, value))

    vm.hook_add(UC_HOOK_CODE, on_code)
    vm.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, on_mem)
    vm.emu_start(RX, END, count=500000)
    stop = vm.reg_read(rv.UC_RISCV_REG_PC)
    need(not mem, "unretired external access at stop")
    returned = None
    if frontier:
        need(stop == pc and frame is not None and frame.entered and frame.label == "writer", "not an outstanding writer load")
    else:
        need(stop == END and pc == RX_RET and frame is None and reg(1) == END and abi() == root, "not the real service return")
        returned = reg(10)
        events.append((pc, ("outer-return", END, returned)))
    state = {a: bytes(vm.mem_read(a, n)) for a, n in RANGES.items() if a != STACK}
    return Observation(image.role, tuple(events), tuple(edges), state, stop, returned, frontier, countdown)


def expected_effects(s):
    """Independent ABI/field/order oracle, not used to drive the guest.

    The original pop's implementation is intentionally not modeled here.
    Compare all its observed effects between images; specify its call/result.
    """
    out = []

    def r(label, a, n, v):
        out.append((label, "r", a, n, v))

    def w(label, a, n, v):
        out.append((label, "w", a, n, v))

    def call(label, pc, *args):
        out.append(("call", label, pc, pc + 4, args))

    def ret(label, pc, a0):
        out.append(("return", label, pc + 4, a0))

    rx, b = s.rx, s.band
    r("rx", RX_CUR + 4 * rx, 4, s.head)
    w("rx", BAND_BYTE, 1, 0)
    r("rx", RX_PTR + 4 * rx, 4, SRC + 0x8000 * rx)
    for k in range(s.packets):
        desc, old_id, packet, length, meta0, meta2 = s.incoming(k)
        cur, ring, ahead, record = s.outgoing(k)
        following = (cur + 1) % LIMITS[b]
        free_id = FIRST_FREE_ID + (ID_START + k) % ID_LIMIT
        r("rx", desc + 4, 4, AVAIL | length)
        r("rx", STAT_PTR[rx], 4, STAT[rx])
        r("rx", STAT[rx] + 0x104, 4, k)
        w("rx", STAT[rx] + 0x104, 4, k + 1)
        r("rx", POOL_PTR, 4, POOL)
        r("rx", desc + 8, 4, packet)
        call("pop", POP_SITE)
        ret("pop", POP_SITE, free_id)
        r("rx", POOL_PTR, 4, POOL)
        w("rx", desc + 8, 4, ((POOL + free_id * 2048) & 0x3fffffff) | AVAIL)
        w("rx", desc + 4, 4, REARM)
        call("writer", WRITER_SITE, packet, length, old_id, desc + 0x10, BAND_BYTE)
        for attempt in range(2 if s.mode == "current-offer" else 1):
            r("writer", desc + 16, 4, meta0)
            r("writer", desc + 24, 4, meta2)
            r("writer", OUT_PTR[b], 4, OUT[b])
            r("writer", HDR_PTR[b], 4, HDR[b])
            r("writer", CUR[b], 2, cur)
            w("writer", BAND_BYTE, 1, b)
            if attempt == 1:
                out.append(("model", "offer", ring + 4, 4, AVAIL))
            held = s.mode == "current-offer" and attempt == 0
            r("writer", ring + 4, 4, QUEUED if held else AVAIL)
            if held:
                r("writer", WAIT_BYTE, 1, 0)
                r("writer", PORT_PTR[b], 4, PORT[b])
                r("writer", PORT[b] + 12, 4, 77 + b)
                out.append(("model", "diagnostic", LOG_FMT[b], cur, 77 + b))
                r("writer", STAT_PTR[b], 4, STAT[b])
                r("writer", STAT[b] + 0x158, 4, 0)
                w("writer", STAT[b] + 0x158, 4, 1)
        r("writer", OUT_PTR[b], 4, OUT[b])
        waits_next = s.mode in ("next-offer", "next-pending")
        r("writer", ahead + 4, 4, QUEUED if waits_next else AVAIL)
        if waits_next:
            r("writer", WAIT_BYTE, 1, 0)
            r("writer", STAT_PTR[b], 4, STAT[b])
            r("writer", STAT[b] + 0x188, 4, 0)
            w("writer", STAT[b] + 0x188, 4, 1)
            r("writer", OUT_PTR[b], 4, OUT[b])
            if s.mode == "next-pending":
                out.append(("frontier", "next", ahead + 4, 4))
                return tuple(out)
            out.append(("model", "offer", ahead + 4, 4, AVAIL))
            r("writer", ahead + 4, 4, AVAIL)
        field = (meta0 >> 14) & 2047
        w("writer", record + 0x24, 4, 0x210000 | (((meta0 >> 26) & 15) << 8) | ((meta2 >> 24) & 127))
        w("writer", record + 0x20, 4, ((old_id << 16) & U32) | 0x180 | ((meta2 >> 31) << 2))
        w("writer", record + 0x28, 4, 0x0fff0008 if field == 2047 else (field << 16) | 8)
        w("writer", record + 0x30, 4, packet)
        w("writer", record + 0x34, 4, length & 0xfff)
        w("writer", ring, 4, record & 0x1fffffff)
        w("writer", ring + 8, 4, 0)
        w("writer", ring + 4, 4, QUEUED)
        if s.mode == "readback-pending":
            out.append(("frontier", "readback", ring + 4, 4))
            return tuple(out)
        r("writer", ring + 4, 4, QUEUED)  # not inferred from the preceding W
        r("writer", CUR[b], 2, cur)
        w("writer", CUR[b], 2, following)
        ret("writer", WRITER_SITE, 0)
        if (k + 1) % 8 == 0:
            r("rx", BAND_BYTE, 1, b)
            w("rx", RXREG + 16 * rx, 4, (s.head + k) % 1024)
            site, count = BATCH, 8
        elif k + 1 == s.packets:
            w("rx", RXREG + 16 * rx, 4, (s.head + k) % 1024)
            r("rx", BAND_BYTE, 1, b)
            site, count = TAIL, (k + 1) % 8
        else:
            continue
        call("publish", site, b, count)
        r("publish", PORT_PTR[b], 4, PORT[b])
        r("publish", CUR[b], 2, following)
        w("publish", PORT[b] + 8, 4, following)
        ret("publish", site, None)  # void a0 has no contract
    w("rx", RX_CUR + 4 * rx, 4, (s.head + s.packets) % 1024)
    out.append(("outer-return", END, 1))
    return tuple(out)


def same_sequence(got, want, label):
    for k, (a, b) in enumerate(zip(got, want)):
        need(a == b, f"{label}: event {k}: observed {a!r}; expected {b!r}")
    need(len(got) == len(want), f"{label}: observed {len(got)} events; expected {len(want)}")


def state_word(state, a, n):
    for lo, data in state.items():
        if lo <= a and a + n <= lo + len(data):
            return int.from_bytes(data[a - lo:a - lo + n], "little")
    raise CheckError(f"invalid snapshot address {a:#x}")


def verify(scene_name, observation):
    s = SCENES[scene_name]
    ordered = observation.ordered
    expected = expected_effects(s)
    label = f"{observation.role}/{scene_name}"
    peripheral = tuple(e for e in ordered if e[0] != "pop" and e[:2] != ("model", "hart"))
    same_sequence(peripheral, expected, label)
    pops = [edge for edge in observation.edges if edge.label == "pop"]
    need(len(pops) == s.packets, f"{label}: original pop count")
    for e in pops:
        path = observation.events[e.first:e.last]
        need(path and path[0] == (POP, ("model", "hart", HART)) and any(a[0] == "pop" for _, a in path), "missing original pop effects")
    blocked = s.mode in ("next-pending", "readback-pending")
    wanted_frontier = expected[-1][1:] if blocked else None
    need(observation.frontier == wanted_frontier and observation.return_a0 == (None if blocked else 1), f"{label}: wrong stop/result")
    for i, edge in enumerate(observation.edges):
        need(edge.entered, "unentered call recorded")
        if blocked and i + 1 == len(observation.edges):
            need(edge.label == "writer" and edge.ret_pc is None and edge.returned is None and
                 edge.restored is None and edge.entry <= observation.stop_pc < edge.limit, "pending writer falsely returned")
        else:
            need(edge.ret_pc is not None and edge.saved == edge.restored, "missing preserved ABI at real return")
    need(observation.countdown == (10000 if s.mode in ("current-offer", "next-offer", "next-pending") else 0),
         f"{label}: incorrect local delay")
    # Check whole rings/records including unused words and the other band. The
    # oracle below applies *expected* writes, never the observed transaction log.
    wanted = fixture(s)
    for e in expected:
        if e[:2] == ("model", "offer") or (e[0] in ("rx", "writer", "publish") and e[1] == "w" and e[2] != BAND_BYTE):
            _, _, a, n, v = e
            install_word(wanted, a, v, n)
    state = observation.state
    for a in (SRC, *OUT, *HDR, PORT[0], RXREG & ~4095):
        need(state[a] == bytes(wanted[a]), f"{label}: snapshot differs at {a:#x}")
    for a, n in [(CUR[0], 2), (CUR[1], 2), (RX_CUR, 4), (RX_CUR + 4, 4), (WAIT_BYTE, 1)] + [
            (st + off, 4) for st in STAT[:2] for off in (0x104, 0x158, 0x180, 0x188)]:
        need(state_word(state, a, n) == state_word(wanted, a, n), f"{label}: wrong final word at {a:#x}")
    need(state_word(state, ID_CUR, 2) == (ID_START + s.packets) % ID_LIMIT, f"{label}: wrong real ID cursor")
    return observation


def compare(scene_name, *images):
    """Trace equality is tuple-by-tuple (including values), not digest-only."""
    by_role = {i.role: i for i in images}
    need(len(images) >= 2 and len(by_role) == len(images), "supply independent pinned images")
    if {"W23_PARENT", "W23_FULL"} <= by_role.keys():
        need(by_role["W23_PARENT"].region(POP, POP_END) == by_role["W23_FULL"].region(POP, POP_END),
             "FULL must use the unmodified W22 runtime pop")
    runs = tuple(verify(scene_name, observe(img, scene_name)) for img in images)
    for obs in runs[1:]:
        same_sequence(obs.ordered, runs[0].ordered, f"ordered {runs[0].role}/{obs.role}/{scene_name}")
        for a, data in runs[0].state.items():
            need(obs.state[a] == data, f"different backing bytes at {a:#x}")
    return runs


def report_writer(obs, edge):
    packet, length, old_id, request, band_out = edge.args
    effects = obs.events[edge.first:edge.last]

    def load(a, n):
        return next(e[-1] for _, e in effects if e[:4] == ("writer", "r", a, n))

    m0, m2 = load(request, 4), load(request + 8, 4)
    band = (m0 >> 25) & 1
    slot = load(CUR[band], 2)
    owner = load(OUT_PTR[band], 4) + 16 * slot + 4
    record = load(HDR_PTR[band], 4) + 128 * slot
    stores, readbacks = [], []
    for pc, e in effects:
        if len(e) == 5 and e[0] == "writer" and e[2:4] == (owner, 4):
            if e[1] == "w":
                stores.append([pc, e[-1]])
            elif stores and e[1] == "r":
                readbacks.append([pc, e[-1]])
    return {"entry": edge.entry, "link": edge.link, "ret_pc": edge.ret_pc, "a0_at_link": edge.returned,
            "rx_descriptor": request - 0x10, "packet": packet, "length": length,
            "buffer_id": sx(old_id & 0xffff, 16), "band_byte": band_out, "metadata_words": [m0, m2],
            "band": band, "queue": (m0 >> 26) & 15, "field11": (m0 >> 14) & 2047,
            "top7": (m2 >> 24) & 127, "top_flag": m2 >> 31,
            "slot": slot, "descriptor": owner - 4, "record": record,
            "owner_stores_pc_value": stores, "readbacks_pc_value": readbacks}


def receipt(name, runs, trace=False):
    ordered = runs[0].ordered
    row = {"case": name, "external_events": len(ordered), "ordered_sha256": sha(json.dumps(ordered, separators=(",", ":")).encode()),
           "images": {}}
    for obs in runs:
        summary = {"stop_pc": obs.stop_pc, "outer_a0": obs.return_a0, "frontier": obs.frontier,
                   "delay_iterations": obs.countdown,
                   "writer": [report_writer(obs, e) for e in obs.edges if e.label == "writer"],
                   "publish_args": [e.args for e in obs.edges if e.label == "publish"]}
        if trace:
            summary["pc_events"] = obs.events
        row["images"][obs.role] = summary
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", action="append", choices=tuple(SCENES), help="repeat to select cases; defaults to all")
    parser.add_argument("--trace", action="store_true", help="include local guest PC/transaction observations")
    args = parser.parse_args()
    images = tuple(load_image(role) for role in PINS)
    print(json.dumps({"CODE_sha256": {i.role: i.digest for i in images}, "ELF_sha256": ELF_PIN,
                      "cpu_only": True, "physical": False,
                      "cases": [receipt(name, compare(name, *images), args.trace) for name in (args.case or SCENES)]},
                     sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
