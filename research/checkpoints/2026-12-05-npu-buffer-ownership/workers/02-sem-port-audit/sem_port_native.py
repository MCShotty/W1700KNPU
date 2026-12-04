"""Isolated RV32 calls on pinned TX7 CODE, with explicit modeled read replies.

A reply word is an input to the load, not a device grant. None at a read
site means stop *before* the instruction executes, not return a zero word.
"""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Optional, Tuple

from unicorn import (Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_PROT_READ,
                     UC_PROT_WRITE, UC_PROT_EXEC, UC_HOOK_CODE,
                     UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ)
from unicorn import riscv_const as rv

TX7_SHA256 = "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b"
BASE, PAGE, U32 = 0x84000000, 0x1000, 0xffffffff
POP, ACQUIRE, RELEASE, HART_ID = 0x84004c16, 0x840064b4, 0x8400651c, 0x84004212
POP_READ, ACQUIRE_READ = 0x84004c44, 0x840064f4
PORT, RAM, TABLE, STACK, RETURN_PC = 0x1ec03000, 0x3e900000, 0x46200000, 0x46400000, 0x46510000
GP, SP = RAM + 0x13a8, STACK + 0xfc0
SELECTOR, CURSOR, STATS_PTR = RAM + 0x1bb8, RAM + 0x1bb4, RAM + 0x1f08
LIMIT, BOUNDARY, TABLE_PTR, TOTAL = GP - 0x7e8, GP + 0x7ec, GP + 0x7dc, GP + 0x7f0
STATS, OK_COUNT, EMPTY_COUNT = RAM + 0x3000, RAM + 0x3050, RAM + 0x3054
INITIAL_TOTAL, INITIAL_OK, INITIAL_EMPTY = U32, 9, 23
X = tuple(getattr(rv, "UC_RISCV_REG_X" + str(i)) for i in range(32))
PC = rv.UC_RISCV_REG_PC
SAVED = (1, 2, 3, 4, 8, 9, *range(18, 28))  # ra, sp, gp, tp and s0..s11


class AuditError(RuntimeError):
    pass


def _need(condition, message):
    if not condition:
        raise AuditError(message)


def read_le(vm, address, width):
    """Read isolated guest memory via Unicorn's host API (not a CPU access)."""
    return int.from_bytes(vm.mem_read(address, width), "little")


def write_le(vm, address, width, value):
    vm.mem_write(address, value.to_bytes(width, "little"))


@dataclass(frozen=True)
class CLW:
    rd: int
    rs1: int
    uimm: int

    def address(self, rs1_value):
        return (rs1_value + self.uimm) & U32


def decode_c_lw(halfword):
    """Decode RV32C C.LW (quadrant 0); not C.LWSP or a store."""
    if not 0 <= halfword <= 0xffff or (halfword & 0xe003) != 0x4000:
        return None
    # inst[12:10] -> uimm[5:3], inst[6] -> uimm[2], inst[5] -> uimm[6].
    offset = ((halfword >> 7) & 0x38) | ((halfword >> 4) & 0x04) | ((halfword << 1) & 0x40)
    return CLW(rd=8 + ((halfword >> 2) & 7), rs1=8 + ((halfword >> 7) & 7), uimm=offset)


@dataclass(frozen=True)
class Reply:
    pc: int
    address: int
    word: Optional[int]  # None is withheld; every u32, including 0, completes a read


@dataclass(frozen=True)
class Access:
    pc: int
    op: str
    address: int
    width: int
    value: int


def _in_port(address):
    return PORT <= address < PORT + PAGE  # include all four modeled banks


@dataclass(frozen=True)
class PendingRead:
    pc: int
    address: int
    decoded: CLW
    rd_before: int


@dataclass(frozen=True)
class CompletedRead:
    pc: int
    address: int
    decoded: CLW
    word: int  # checked in the actual destination at the following instruction


@dataclass(frozen=True)
class Trace:
    pc: int
    a0: Optional[int]  # caller result, only set on return to RETURN_PC
    events: Tuple[Access, ...]
    hart_reads: Tuple[Tuple[int, int], ...]
    pending: Optional[PendingRead]
    readback: Optional[CompletedRead]
    last_pc: int  # last code hook (at RET on a completed call, at C.LW on a stall)
    code_hooks: int  # code-hook visits, not an instruction-retirement counter

    @property
    def port_events(self):
        return tuple(e for e in self.events if _in_port(e.address))

    @property
    def port_reads(self):
        return sum(e.op == "r" for e in self.port_events)

    @property
    def port_writes(self):
        return sum(e.op == "w" for e in self.port_events)


def _new_vm(arg0=0):
    vm = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
    for addr, size in ((RAM, 0x5000), (PORT, PAGE), (STACK, PAGE), (TABLE, PAGE)):
        vm.mem_map(addr, size, UC_PROT_READ | UC_PROT_WRITE)
    vm.mem_map(RETURN_PC, PAGE, UC_PROT_READ | UC_PROT_EXEC)
    for i in range(1, 32):
        vm.reg_write(X[i], 0x1beb0010 + 17 * i)
    for i, value in ((1, RETURN_PC), (2, SP), (3, GP), (10, arg0)):
        vm.reg_write(X[i], value)
    return vm


def _call(vm, entry, hart, reply=None):
    """Run one caller in an initialized VM. No resume or implicit release."""
    _need(0 <= hart <= U32, "mhartid must fit RV32")
    if reply is not None:
        _need(_in_port(reply.address) and (reply.address & 3) == 0, "unaligned or non-port reply")
        _need(reply.word is None or 0 <= reply.word <= U32, "reply must fit a word")
    saved = tuple(vm.reg_read(X[i]) for i in SAVED)
    events, hart_reads = [], []
    pending = readback = in_flight = stopped = fault = None
    at_pc, visits = entry, 0

    def fail(uc, exc):
        nonlocal fault
        if fault is None:
            fault = exc
        uc.emu_stop()

    def memory(uc, op, address, width, value, _):
        try:
            if op == UC_MEM_READ:
                if _in_port(address):
                    _need(in_flight is not None and (at_pc, address, width) ==
                          (reply.pc, reply.address, 4), "unexpected CPU port read")
                events.append(Access(at_pc, "r", address, width, read_le(uc, address, width)))
            else:
                events.append(Access(at_pc, "w", address, width, value & ((1 << (8 * width)) - 1)))
        except Exception as exc:  # stop instead of letting a callback exception escape
            fail(uc, exc)

    def code(uc, pc, size, _):
        nonlocal at_pc, visits, pending, readback, in_flight, stopped
        if pc == RETURN_PC:  # not part of the callee trace
            return
        at_pc = pc
        visits += 1
        try:
            if in_flight is not None:
                decoded, start = in_flight
                _need(pc == reply.pc + 2 and events[start:] == [
                    Access(reply.pc, "r", reply.address, 4, reply.word)], "expected one C.LW access")
                word = uc.reg_read(X[decoded.rd]) & U32
                _need(word == reply.word, "modeled reply did not reach the C.LW destination")
                readback = CompletedRead(reply.pc, reply.address, decoded, word)
                in_flight = None

            if reply is not None and pc == reply.pc:
                _need(pending is None and readback is None, "status load reached twice")
                decoded = decode_c_lw(read_le(uc, pc, 2)) if size == 2 else None
                # s2: c.lw a4,0(a4); s3: c.lw a5,0(a4). rd is NOT the address base.
                address = None if decoded is None else decoded.address(uc.reg_read(X[decoded.rs1]))
                if address != reply.address:
                    kind = "withheld" if reply.word is None else "completed"
                    raise AuditError(f"{kind} load did not reach the modeled port address at {pc:#x}"
                                     f" (effective {address!r}, expected {reply.address:#x})")
                if reply.word is None:
                    pending = PendingRead(pc, address, decoded, uc.reg_read(X[decoded.rd]))
                    stopped = (tuple(uc.reg_read(reg) for reg in X), len(events))
                    uc.emu_stop()  # BEFORE the load: no port value, register write, or PC advance
                    return
                write_le(uc, address, 4, reply.word)  # explicit reply input, not a CPU write
                in_flight = (decoded, len(events))
                return

            if size == 4:
                insn = read_le(uc, pc, 4)
                if (insn & 0xfffff07f) == 0xf1402073:  # csrr rd,mhartid (s2/s5)
                    rd = (insn >> 7) & 31
                    _need(rd != 0, "unexpected discarded mhartid")
                    hart_reads.append((pc, hart))
                    uc.reg_write(X[rd], hart)
                    uc.reg_write(PC, pc + 4)
        except Exception as exc:
            fail(uc, exc)

    mem_hook = vm.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, memory)
    code_hook = vm.hook_add(UC_HOOK_CODE, code)
    try:
        vm.emu_start(entry, RETURN_PC, count=300)
    finally:
        vm.hook_del(code_hook)
        vm.hook_del(mem_hook)
    if fault is not None:
        raise fault
    pc = vm.reg_read(PC)
    if pending is not None:
        _need(pc == pending.pc and stopped == (tuple(vm.reg_read(reg) for reg in X), len(events)),
              "withheld load advanced PC, changed registers, or accessed memory")
        a0 = None
    else:
        _need(pc == RETURN_PC and tuple(vm.reg_read(X[i]) for i in SAVED) == saved,
              "call did not return to its caller with the saved registers intact")
        _need(reply is None or (reply.word is not None and readback is not None),
              "call returned without the planned read completion")
        a0 = vm.reg_read(X[10]) & U32
    trace = Trace(pc, a0, tuple(events), tuple(hart_reads), pending, readback, at_pc, visits)
    _need(trace.port_reads == int(readback is not None), "port-read count changed")
    return trace


@dataclass(frozen=True)
class Ring:
    current: int = 3
    limit: int = 128
    boundary: int = 31
    ticket: int = 0x123
    stats: bool = True

    def seed(self, vm):
        _need(0 <= self.current < self.limit <= PAGE // 2 and 0 <= self.boundary < self.limit,
              "ring indices must be in range")
        for addr, width, value in (
            (CURSOR, 2, self.current), (LIMIT, 4, self.limit), (BOUNDARY, 2, self.boundary),
            (TABLE_PTR, 4, TABLE), (TABLE + 2 * self.current, 2, self.ticket),
            (STATS_PTR, 4, STATS if self.stats else 0), (TOTAL, 4, INITIAL_TOTAL),
            (OK_COUNT, 4, INITIAL_OK), (EMPTY_COUNT, 4, INITIAL_EMPTY),
        ):
            write_le(vm, addr, width, value)


@dataclass(frozen=True)
class RingState:
    cursor: int
    total: int
    ok: int
    empty: int

    @classmethod
    def capture(cls, vm):
        return cls(read_le(vm, CURSOR, 2), read_le(vm, TOTAL, 4),
                   read_le(vm, OK_COUNT, 4), read_le(vm, EMPTY_COUNT, 4))


@dataclass(frozen=True)
class PopTrace:
    call: Trace
    before: RingState
    after: RingState


class RawTX7:
    """Full digest check on a local raw CODE file, before mapping or decoding."""
    def __init__(self, path):
        data = Path(path).read_bytes()
        if sha256(data).hexdigest() != TX7_SHA256:
            raise ValueError("W22_TX7 raw CODE SHA-256 does not match the pinned TX7 image")
        self._code = data

    def _vm(self, selector, arg0=0):
        vm = _new_vm(arg0)
        vm.mem_map(BASE, (len(self._code) + PAGE - 1) & -PAGE, UC_PROT_READ | UC_PROT_EXEC)
        vm.mem_write(BASE, self._code)
        write_le(vm, SELECTOR, 4, selector)
        return vm

    @staticmethod
    def _native(vm, entry, hart, reply=None):
        trace = _call(vm, entry, hart, reply)
        _need(trace.hart_reads == ((POP if entry == POP else HART_ID, hart),),
              "native mhartid path changed")
        return trace

    def pop(self, hart, selector, word, ring=Ring()):
        vm = self._vm(selector)
        ring.seed(vm)
        before = RingState.capture(vm)
        reply = Reply(POP_READ, PORT | ((selector & 31) << 2), word)
        trace = self._native(vm, POP, hart, reply)
        return PopTrace(trace, before, RingState.capture(vm))

    def try_acquire(self, hart, selector, word):
        vm = self._vm(selector, arg0=SELECTOR)
        address = PORT | ((hart & 3) << 10) | ((selector & 31) << 2)
        return self._native(vm, ACQUIRE, hart, Reply(ACQUIRE_READ, address, word))

    def release(self, hart, selector):
        """Sample the release routine independently; never follow a pending/failed try."""
        return self._native(self._vm(selector, arg0=SELECTOR), RELEASE, hart)
