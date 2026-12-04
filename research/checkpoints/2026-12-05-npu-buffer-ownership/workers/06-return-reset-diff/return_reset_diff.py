"""Offline effects oracle and pinned TX7 RV32 runner for two native bodies."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

TX7_SHA256 = "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b"
CODE_BASE = 0x84000000
RETURN_ENTRY, REINIT_ENTRY = 0x84004B96, 0x84004E1C
ACQUIRE, RELEASE = 0x840064B4, 0x8400651C
BODY_END = {RETURN_ENTRY: 0x84004C16, REINIT_ENTRY: 0x84004E76}

PAGE = 0x1000
RAM = 0x3E900000
GP = RAM + 0x13A8             # s7:14
LIMIT, RING_PTR, PRODUCER = GP - 0x7E8, GP + 0x7DC, GP + 0x7EC
CONSUMER = RAM + 0x1BB4      # s7:40, not touched by the return body
COUNT, STATS_PTR = 0x3E901BB0, 0x3E901F08
STATS, STATS_WORD = RAM + 0x3000, RAM + 0x304C
RETURN_LOCK = 0x3E901BC4
REINIT_A, REINIT_B = 0x3E901BA8, 0x3E901B9C
TABLE_PTR = GP + 0x7E0
CLEAR_GLOBAL, CLEAR_GP = 0x3E901BA4, GP + 0x7D8

RING_REGION, TABLE_REGION = 0x46200000, 0x46300000
RING, TABLE = RING_REGION + PAGE, TABLE_REGION + PAGE
STACK, STOP = 0x46400000, 0x46510000
RING_LEN, ID_COUNT, TICKET = 128, 0x4000, 0x1234
STATS_SEED = 0xFFFF          # ordinary accumulated stat, crosses a halfword on +1

# ('r'/'w', address, size in bytes, unsigned value)
# ('call', actual helper entry PC, descriptor pointer, link/continuation PC)
Event = tuple[str, int, int, int]


@dataclass(frozen=True)
class Scene:
    entry: int
    a0: int
    memory: dict[int, bytes]


@dataclass(frozen=True)
class Effects:
    trace: tuple[Event, ...]
    memory: dict[int, bytes]


def _ram(fields):
    ram = bytearray(b"\x6d" * 0x5000)
    for addr, size, value in fields:
        at = addr - RAM
        ram[at:at + size] = value.to_bytes(size, "little")
    return bytes(ram)


def return_scene(*, wrap, stats, decorated=False):
    old, consumer = (127, 96) if wrap else (37, 11)
    # Space remains with either cursor choice. The one returned ticket is not
    # among the ring's IDs. The high half changes only the raw register input.
    ram = _ram(((LIMIT, 4, RING_LEN), (RING_PTR, 4, RING), (PRODUCER, 2, old),
                (CONSUMER, 2, consumer), (COUNT, 4, old - consumer - 1),
                (RETURN_LOCK, 4, 0xA3), (STATS_PTR, 4, STATS if stats else 0),
                (STATS_WORD, 4, STATS_SEED)))
    slots = b"".join(i.to_bytes(2, "little") for i in range(RING_LEN))
    ring_memory = b"\x5a" * PAGE + slots.ljust(2 * PAGE, b"\x5a")
    a0 = TICKET | (0xA5C30000 if decorated else 0)
    return Scene(RETURN_ENTRY, a0, {RAM: ram, RING_REGION: ring_memory})


def reinit_scene():
    # Independent, pre-use table fixture: no clients, tokens or owners. All
    # entries are valid IDs, and the nonidentity permutation exercises each
    # store. The two seeded halfwords are not an ownership/quiescence test.
    ram = _ram(((REINIT_A, 4, 0xA9), (REINIT_B, 4, 0xB5), (TABLE_PTR, 4, TABLE),
                (CLEAR_GLOBAL, 2, 0xE7), (CLEAR_GP, 2, 0xE7)))
    entries = b"".join(((i + 1) % ID_COUNT).to_bytes(2, "little")
                       for i in range(ID_COUNT))
    guard = b"\xb6" * PAGE
    return Scene(REINIT_ENTRY, 0, {RAM: ram, TABLE_REGION: guard + entries + guard})


class _Journal:
    def __init__(self, scene):
        self.memory = {addr: bytearray(data) for addr, data in scene.memory.items()}
        self.trace = []

    def span(self, addr, size):
        for base, buf in self.memory.items():
            delta = addr - base
            if 0 <= delta and delta + size <= len(buf):
                return buf, delta
        raise ValueError(f"oracle access outside fixture: {addr:#x}+{size}")

    def read(self, addr, size):
        buf, at = self.span(addr, size)
        value = int.from_bytes(buf[at:at + size], "little")
        self.trace.append(("r", addr, size, value))
        return value

    def write(self, addr, size, value):
        buf, at = self.span(addr, size)
        value &= (1 << (8 * size)) - 1
        buf[at:at + size] = value.to_bytes(size, "little")
        self.trace.append(("w", addr, size, value))

    def call(self, helper, desc, link):
        self.trace.append(("call", helper, desc, link))


def oracle(scene):
    """s2/s3 assembly effects; no firmware execution or semaphore model."""
    m = _Journal(scene)
    if scene.entry == RETURN_ENTRY:
        m.call(ACQUIRE, RETURN_LOCK, 0x84004BAA)
        old = m.read(PRODUCER, 2)
        limit = m.read(LIMIT, 4)
        ring = m.read(RING_PTR, 4)
        count = m.read(COUNT, 4)
        context = m.read(STATS_PTR, 4)
        next16 = (old + 1) & 0xFFFF
        m.write(ring + 2 * old, 2, scene.a0 & 0xFFFF)
        m.write(COUNT, 4, count + 1)
        m.write(PRODUCER, 2, 0 if next16 == limit else next16)
        if context:
            counter = context + 0x4C
            m.write(counter, 4, m.read(counter, 4) + 1)
        m.call(RELEASE, RETURN_LOCK, STOP)  # tail transfer, caller's link
    elif scene.entry == REINIT_ENTRY:
        m.call(ACQUIRE, REINIT_A, 0x84004E2C)
        m.call(ACQUIRE, REINIT_B, 0x84004E38)
        table = m.read(TABLE_PTR, 4)
        for ticket in range(ID_COUNT):
            m.write(table + 2 * ticket, 2, ticket)
        m.write(CLEAR_GLOBAL, 2, 0)
        m.write(CLEAR_GP, 2, 0)
        m.call(RELEASE, REINIT_A, 0x84004E66)  # same order, not LIFO
        m.call(RELEASE, REINIT_B, STOP)
    else:
        raise ValueError("not one of the two native entries")
    return Effects(tuple(m.trace), {addr: bytes(buf) for addr, buf in m.memory.items()})


class NativeTX7:
    """Fetch actual pinned instructions, suspending at the two helper entries."""

    def __init__(self, path):
        raw = Path(path).read_bytes()
        if sha256(raw).hexdigest() != TX7_SHA256:
            raise ValueError("W22_TX7 must be the full SHA-256-pinned flat TX7 CODE")
        if CODE_BASE + len(raw) < 0x8400655C:
            raise ValueError("TX7 CODE cannot cover the specified addresses")
        self._code = raw

    def run(self, scene):
        from unicorn import (Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_PROT_READ,
                             UC_PROT_WRITE, UC_PROT_EXEC, UC_HOOK_CODE,
                             UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ)
        from unicorn import riscv_const as rv

        end = BODY_END[scene.entry]
        regs = [getattr(rv, f"UC_RISCV_REG_X{i}") for i in range(32)]
        pc_reg = rv.UC_RISCV_REG_PC
        u = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
        rw, rx = UC_PROT_READ | UC_PROT_WRITE, UC_PROT_READ | UC_PROT_EXEC
        code_len = (len(self._code) + PAGE - 1) & -PAGE
        u.mem_map(CODE_BASE, code_len, rw)
        u.mem_write(CODE_BASE, self._code)
        u.mem_protect(CODE_BASE, code_len, rx)
        for addr, buf in scene.memory.items():
            u.mem_map(addr, len(buf), rw)
            u.mem_write(addr, buf)
        u.mem_map(STACK, PAGE, rw)
        u.mem_map(STOP, PAGE, rx)
        # No MMIO is mapped. All data accesses outside the fixture or private
        # stack are errors, not readbacks supplied to a real lock helper.
        for i in range(1, 32):
            u.reg_write(regs[i], 0x1BEB0010 + 17 * i)
        for i, v in ((1, STOP), (2, STACK + 0xFC0), (3, GP), (10, scene.a0)):
            u.reg_write(regs[i], v)
        saved_regs = (2, 3, 4, 8, 9, *range(18, 28))
        saved = [u.reg_read(regs[i]) for i in saved_regs]

        trace = []
        paused = fault = None
        spans = [(addr, addr + len(buf)) for addr, buf in scene.memory.items()]

        def data(vm, op, addr, size, value, _):
            nonlocal fault
            if STACK <= addr and addr + size <= STACK + PAGE:
                return  # ABI scaffolding, not a logical effect
            if not any(lo <= addr and addr + size <= hi for lo, hi in spans):
                fault = f"unexpected data access {addr:#x}+{size}"
                vm.emu_stop()
                return
            if op == UC_MEM_READ:
                trace.append(("r", addr, size, int.from_bytes(vm.mem_read(addr, size), "little")))
            else:
                trace.append(("w", addr, size, value & ((1 << (8 * size)) - 1)))

        def instruction(vm, pc, size, _):
            nonlocal paused, fault
            if pc in (ACQUIRE, RELEASE):
                # Stops BEFORE executing the helper, on an actual transfer.
                paused = (pc, vm.reg_read(regs[10]), vm.reg_read(regs[1]))
                vm.emu_stop()
            elif not (scene.entry <= pc and pc + size <= end):
                fault = f"PC left native body at {pc:#x}"
                vm.emu_stop()

        u.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, data)
        u.hook_add(UC_HOOK_CODE, instruction)
        resume = scene.entry
        for _ in range(5):  # at most four boundary stops and one continuation
            paused = None
            u.emu_start(resume, STOP, count=70000)
            if fault is not None:
                raise RuntimeError(fault)
            pc = u.reg_read(pc_reg)
            if paused is None:
                if pc != STOP:
                    raise RuntimeError(f"native body did not finish (PC {pc:#x})")
                break
            target, desc, link = paused
            if pc != target or (link != STOP and not (scene.entry <= link < end and link % 2 == 0)):
                raise RuntimeError(f"unexpected helper boundary PC/link: {pc:#x}/{link:#x}")
            trace.append(("call", target, desc, link))
            # Abstract ordinary call completion only. No lock state or pending
            # read exists in this runner; this is not a synthesized MMIO grant.
            # Clobber caller-saved registers, leaving the actual link intact.
            for i in (5, 6, 7, *range(11, 18), 28, 29, 30, 31):
                u.reg_write(regs[i], 0xCC000000 + i)
            u.reg_write(regs[10], 0)
            resume = link
            if resume == STOP:
                u.reg_write(pc_reg, STOP)  # abstract tail helper return
                break
        else:
            raise RuntimeError("too many helper boundaries")

        if u.reg_read(pc_reg) != STOP or [u.reg_read(regs[i]) for i in saved_regs] != saved:
            raise RuntimeError("native body did not preserve caller ABI")
        return Effects(tuple(trace), {addr: bytes(u.mem_read(addr, len(buf)))
                                      for addr, buf in scene.memory.items()})
