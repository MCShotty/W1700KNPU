"""Offline bounded, ordinary 4ff8 native/hosted-C differential (Python 3.10+)."""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter
import ctypes as ct
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from functools import cached_property
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
from tempfile import TemporaryDirectory
from typing import NamedTuple, Sequence

CODE = 0x84000000  # s8: flat CODE view, also checked against s2 below
ENTRY, ENTRY_END = 0x84004FF8, 0x840051C4
POINTER_PC, POINTERS = 0x8400505E, 0x8401B1F0
LOCK, COUNT, ATTEMPTS, USED, TABLE = (0x3E901BCC, 0x3E901BD4, 0x3E901BDC,
                                      0x3E901BE0, 0x3E901BE4)
STRIDE, CAP, U32 = 8, 100, 0xFFFFFFFF
TABLE_END = TABLE + STRIDE * CAP
BASE, POOL, ALIGN = 0x3E800000, 0x78000, 32
REFUSAL, LAST_START = BASE + POOL, BASE + POOL - 2
ACQUIRE, RELEASE, DIAG = 0x840064B4, 0x8400651C, 0x840048F4
FMT_HIT, FMT_START, FMT_QUOTA = 0x8401B2F8, 0x8401B32C, 0x8401B2AC
FRESH = bytes(TABLE_END - LOCK)


@dataclass(frozen=True)
class Pin:
    name: str
    env: str
    sha256: str


TX7 = Pin("TX7", "W22_TX7", "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b")
W20 = Pin("W20", "W22_PARENT", "9c1b02d1576156746153e50198421a76d88f6e6bc7b424d76b41614374d5e22e")
PINS = (TX7, W20)


def need(ok: bool, what: str) -> None:
    if not ok:
        raise AssertionError(what)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Rom:
    pin: Pin
    data: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if self.pin not in PINS or type(self.data) is not bytes:
            raise ValueError("use an immutable and known raw CODE view")
        digest = sha(self.data)
        if digest != self.pin.sha256:
            raise ValueError(f"{self.pin.env}: unexpected full CODE SHA-256 {digest}")

    @classmethod
    def local(cls, pin: Pin) -> Rom:
        path = os.environ.get(pin.env)
        if not path:
            raise ValueError(f"{pin.env} must name the pinned local raw {pin.name} CODE file")
        return cls(pin, Path(path).read_bytes())

    def uint(self, address: int, width: int) -> int:
        off = address - CODE
        need(width in (1, 2, 4) and 0 <= off <= len(self.data) - width,
             f"out-of-view ROM read: {address:#x}/{width}")
        return int.from_bytes(self.data[off:off + width], "little")


def pinned_pointer_slots(rom: Rom) -> int:
    # s2: auipc a5; addi a5,a5,imm; s1 *= 8; s1 += a5; lw a0,4(s1).
    upper, lower = (rom.uint(POINTER_PC + n, 4) for n in (0, 4))
    need((upper & 0xFFF) == 0x797 and (lower & 0xFFFFF) == 0x78793,
         f"{rom.pin.name}: not the s2 PC-relative pointer base")
    imm = lower >> 20
    signed = imm if imm < 0x800 else imm - 0x1000
    slots = (POINTER_PC + (upper & 0xFFFFF000) + signed + 4) & U32
    need(slots == POINTERS, f"{rom.pin.name}: changed catalog pointer slots")
    return slots


class Selector(IntEnum):
    UPPER = 0  # 0x81..0xff
    LOWER = 1  # 0..0x80


@dataclass(frozen=True)
class Request:
    """RV32 a0 = ordinary kind, a1 = matching ROM selector (s3)."""
    kind: int
    selector: Selector

    def __post_init__(self) -> None:
        if type(self.kind) is not int or not 0 <= self.kind <= 0xFF:
            raise ValueError("kind must be an ordinary unsigned 8-bit value")
        if self.selector is not (Selector.LOWER if self.kind <= 0x80 else Selector.UPPER):
            raise ValueError("selector does not match the ordinary kind")

    @classmethod
    def ordinary(cls, kind: int) -> Request:
        if type(kind) is not int:
            raise ValueError("kind must be an integer")
        return cls(kind, Selector.LOWER if kind <= 0x80 else Selector.UPPER)


@dataclass(frozen=True)
class Definition:
    request: Request
    tag: int
    size: int
    address: int  # ROM row, not the allocation target

    @property
    def kind(self) -> int:
        return self.request.kind


@dataclass(frozen=True)
class CatalogList:
    selector: Selector
    root: int
    sentinel: int
    definitions: tuple[Definition, ...]

    @property
    def absent(self) -> tuple[int, ...]:
        present = {d.kind for d in self.definitions}
        band = range(0, 0x81) if self.selector is Selector.LOWER else range(0x81, 0x100)
        return tuple(k for k in band if k not in present)


@dataclass(frozen=True)
class Inventory:
    rom: Rom
    lists: tuple[CatalogList, CatalogList]

    @cached_property
    def definitions(self) -> tuple[Definition, ...]:
        return tuple(d for group in self.lists for d in group.definitions)

    @cached_property
    def rom_lanes(self) -> frozenset[tuple[int, int]]:
        lanes = {(POINTERS + STRIDE * g.selector, 4) for g in self.lists}
        lanes.update((g.sentinel, 2) for g in self.lists)
        for d in self.definitions:
            lanes.update(((d.address, 2), (d.address + 2, 1), (d.address + 4, 4)))
        return frozenset(lanes)

    def definition(self, req: Request) -> Definition:
        for d in self.definitions:
            if d.request == req:
                return d
        raise ValueError("native histories require a definition in the selected ROM list")


def read_catalog(rom: Rom) -> Inventory:
    slots = pinned_pointer_slots(rom)
    lists = []
    for selector in Selector:
        root = rom.uint(slots + STRIDE * selector, 4)
        need(root % 4 == 0, "definition list must be word-aligned")
        rows, seen = [], set()
        limit = 0x81 if selector is Selector.LOWER else 0x7F
        for i in range(limit + 1):  # the whole selector band, plus one sentinel
            row = root + i * STRIDE
            k = rom.uint(row, 2)
            if k == 0xFFFF:
                lists.append(CatalogList(selector, root, row, tuple(rows)))
                break
            req = Request(k, selector)
            need(k not in seen and i < limit, "duplicate kind or missing ROM sentinel")
            seen.add(k)
            # Do not filter zero or unknown tags: inventory first, profile assertions later.
            rows.append(Definition(req, rom.uint(row + 2, 1), rom.uint(row + 4, 4), row))
        else:
            raise AssertionError("missing ROM sentinel")
    upper, lower = lists
    need(upper.sentinel + 2 <= lower.root or lower.sentinel + 2 <= upper.root,
         "catalog lists overlap")
    return Inventory(rom, (upper, lower))


def inventory_report(inv: Inventory) -> dict:
    ds = inv.definitions
    zero = [d.kind for d in ds if d.size == 0]
    tags = Counter(d.tag for d in ds)
    sizes = [d.size for d in ds]
    upper, lower = inv.lists
    summary = (len(upper.definitions), len(lower.definitions), min(sizes), max(sizes), sum(sizes))
    need(summary == (6, 18, 4, 303168, 753176), f"unexpected pinned inventory: {summary}")
    need(not zero and tags == {0: 24}, f"unexpected zero-size kinds or alignment tags: {zero}, {tags}")
    present = {d.kind for d in ds}
    absent = set(upper.absent) | set(lower.absent)
    need(len(present) == 24 and len(absent) == 232 and not (present & absent)
         and (present | absent) == set(range(256)), "ordinary ROM classification is not exhaustive")
    return dict(code=inv.rom.pin.sha256, pool_bytes=POOL, defined=len(ds),
                min_size=min(sizes), max_size=max(sizes), total_size=sum(sizes),
                zero_size_defined=zero, tags=dict(tags), absent_count=len(absent),
                selectors=[dict(selector=int(g.selector), root=g.root, sentinel=g.sentinel,
                                defined=[d.kind for d in g.definitions], absent=g.absent)
                           for g in inv.lists])


def load_inventories() -> tuple[Inventory, Inventory]:
    tx7, w20 = (read_catalog(Rom.local(p)) for p in PINS)
    for inv in (tx7, w20):
        inventory_report(inv)
    return tx7, w20


def align(value: int, unit: int = ALIGN) -> int:
    return (value + unit - 1) // unit * unit


class Mem(NamedTuple):
    op: str
    address: int
    width: int
    value: int


class Helper(NamedTuple):
    target: int
    args: tuple[int, ...]


Event = Mem | Helper


def meta_lane(address: int, width: int) -> bool:
    return ((address in (COUNT, ATTEMPTS, USED) and width == 4) or
            (TABLE <= address < TABLE_END and ((address - TABLE) % STRIDE, width) in ((0, 2), (4, 4))))


def get(data: bytes | bytearray, address: int, width: int) -> int:
    off = address - LOCK
    return int.from_bytes(data[off:off + width], "little")


def put(data: bytearray, event: Mem) -> None:
    off = event.address - LOCK
    data[off:off + event.width] = event.value.to_bytes(event.width, "little")


@dataclass(frozen=True)
class State:
    raw: bytes = field(default=FRESH, repr=False)

    @property
    def count(self) -> int:
        return get(self.raw, COUNT, 4)

    @property
    def attempts(self) -> int:
        return get(self.raw, ATTEMPTS, 4)

    @property
    def used(self) -> int:
        return get(self.raw, USED, 4)

    @property
    def ordered(self) -> tuple[tuple[int, int], ...]:
        need(self.count <= CAP, "table count exceeds snapshot")
        slots = range(TABLE, TABLE + self.count * STRIDE, STRIDE)
        return tuple((get(self.raw, slot, 2), get(self.raw, slot + 4, 4)) for slot in slots)


@dataclass(frozen=True)
class _Plan:
    path: str
    returned: int
    after: State
    writes: tuple[Mem, ...]
    calls: tuple[Helper, ...]


TAKE, DROP = Helper(ACQUIRE, (LOCK,)), Helper(RELEASE, (LOCK,))


def _plan(inv: Inventory, before: State, req: Request) -> _Plan:
    """Independent expected state and safety preflight; no emulator or C calls."""
    d = inv.definition(req)
    need(d.size > 0 and d.tag == 0 and before.used <= POOL and before.count < CAP,
         "outside bounded, defined, 32-aligned raw profile")
    for k, returned in before.ordered:
        if k == req.kind:
            return _Plan("hit", returned, before, (), (TAKE, Helper(DIAG, (FMT_HIT, k, returned)), DROP))

    tries = (before.attempts + 1) & U32
    writes = (Mem("w", ATTEMPTS, 4, tries),)
    start = BASE + align(before.used)
    if start > LAST_START:
        need(start == REFUSAL, "bounded cursor cannot align beyond pool")
        path, returned = "start-bound", REFUSAL
        calls = (TAKE, Helper(DIAG, (FMT_START, req.kind, before.used, before.count, start)), DROP)
    else:
        end = start - BASE + d.size
        if end > POOL:
            raise ValueError("not a bounded history: 4ff8 does not check extent end")
        slot = TABLE + STRIDE * before.count
        writes += (Mem("w", slot, 2, req.kind), Mem("w", slot + 4, 4, start),
                   Mem("w", USED, 4, end), Mem("w", COUNT, 4, before.count + 1))
        path = "first" if before.used == 0 else "aligned" if before.used % ALIGN == 0 else "round-up"
        returned, calls = start, (TAKE, DROP)
    new = bytearray(before.raw)
    for write in writes:
        put(new, write)
    return _Plan(path, returned, State(bytes(new)), writes, calls)


Word = ct.c_uint32
CRead = ct.CFUNCTYPE(Word, Word, Word)
CWrite = ct.CFUNCTYPE(None, Word, Word, Word)
CCall = ct.CFUNCTYPE(Word, Word, Word, Word, Word, Word, Word, Word)


def build_c(directory: Path, *, shared: bool) -> Path:
    here = Path(__file__).resolve().parent
    out = directory / ("catalog_ref.so" if shared else "catalog_fixture")
    flags = ["-shared", "-fPIC", "-DW22_CATALOG_SHARED"] if shared else []
    subprocess.run([*shlex.split(os.environ.get("CC", "cc")), "-std=c11", "-DW19_HOSTED", "-UNDEBUG",
                    "-O2", "-Wall", "-Wextra", "-Werror", *flags, str(here / "routine.c"),
                    str(here / "test.c"), "-o", str(out)], check=True, timeout=60)
    return out


def load_reference(directory: Path) -> ct.CDLL:
    lib = ct.CDLL(str(build_c(directory, shared=True)))
    lib.catalog_reference_step.argtypes = [Word, Word, CRead, CWrite, CCall]
    lib.catalog_reference_step.restype = Word
    return lib


@dataclass(frozen=True)
class _Result:
    returned: int
    state: State
    trace: tuple[Event, ...]
    marks: frozenset[int] = frozenset()


class _Hosted:
    def __init__(self, inv: Inventory, lib: ct.CDLL):
        self.inv, self.lib = inv, lib
        self.memory = bytearray(FRESH)
        self.events: list[Event] = []
        self.fault: str | None = None
        self.read_cb, self.write_cb, self.call_cb = CRead(self.read), CWrite(self.write), CCall(self.call)

    def read(self, address: int, width: int) -> int:
        if meta_lane(address, width):
            value = get(self.memory, address, width)
        elif (address, width) in self.inv.rom_lanes:
            value = self.inv.rom.uint(address, width)
        else:
            self.fault = f"unexpected C load {address:#x}/{width}"
            return 0xFFFF  # stop a reference scan; report fault after returning to Python
        self.events.append(Mem("r", address, width, value))
        return value

    def write(self, address: int, width: int, value: int) -> None:
        if not meta_lane(address, width) or value >= (1 << (8 * width)):
            self.fault = f"unexpected C store {address:#x}/{width}={value:#x}"
            return
        event = Mem("w", address, width, value)
        self.events.append(event)
        put(self.memory, event)

    def call(self, target: int, argc: int, *args: int) -> int:
        if not 1 <= argc <= 5:
            self.fault = f"unexpected C helper arity {argc}"
        self.events.append(Helper(target, args[:argc]))
        return 0

    def step(self, req: Request) -> _Result:
        self.events.clear()
        self.fault = None
        ret = self.lib.catalog_reference_step(req.kind, int(req.selector), self.read_cb,
                                              self.write_cb, self.call_cb)
        need(self.fault is None, self.fault or "C bus")
        return _Result(ret, State(bytes(self.memory)), tuple(self.events))


PAGE, META_PAGE, STACK, STOP = 4096, LOCK & ~4095, 0x46400000, 0x46510000
LINKS = {
    ACQUIRE: (0x84005010,),
    RELEASE: (0x840050DC, 0x84005114, 0x8400516C, 0x84005192),
    DIAG: (0x84005108, 0x84005160, 0x840051A4),
}
DIAG_ARGS = {FMT_HIT: 3, FMT_START: 5, FMT_QUOTA: 4}
SAVED = (2, 3, 4, 8, 9, *range(18, 28))  # SP, GP, TP and s0..s11
COMMIT_PC, START_REFUSE_PC, QUOTA_PC = 0x840050AA, 0x84005150, 0x84005182
FIRST_PC, HIT_PC, ROUND_PC = 0x8400517C, 0x840050F6, 0x8400513E
MARKS = frozenset((COMMIT_PC, START_REFUSE_PC, QUOTA_PC, FIRST_PC, HIT_PC, ROUND_PC))


class _Native:
    def __init__(self, inv: Inventory):
        import unicorn as u
        from unicorn import riscv_const as rv

        self.inv = inv
        self.vm = u.Uc(u.UC_ARCH_RISCV, u.UC_MODE_RISCV32)
        self.read_op = u.UC_MEM_READ
        self.r = tuple(getattr(rv, f"UC_RISCV_REG_X{i}") for i in range(32))
        self.pc = rv.UC_RISCV_REG_PC
        for address, size, prot in ((CODE, align(len(inv.rom.data), PAGE), u.UC_PROT_READ | u.UC_PROT_EXEC),
                                    (META_PAGE, PAGE, u.UC_PROT_READ | u.UC_PROT_WRITE),
                                    (STACK, PAGE, u.UC_PROT_READ | u.UC_PROT_WRITE),
                                    (STOP, PAGE, u.UC_PROT_READ | u.UC_PROT_EXEC)):
            self.vm.mem_map(address, size, prot)
        self.vm.mem_write(CODE, inv.rom.data)
        self.vm.mem_write(LOCK, FRESH)
        self.events: list[Event] = []
        self.marks: set[int] = set()
        self.fault: str | None = None
        self.link: int | None = None
        self.hooks = (self.vm.hook_add(u.UC_HOOK_CODE, self.instruction),
                      self.vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, self.memory))

    def close(self) -> None:
        for hook in self.hooks:
            self.vm.hook_del(hook)

    def fail(self, vm, why: str) -> None:
        self.fault = why
        vm.emu_stop()

    def instruction(self, vm, pc: int, _size: int, _user) -> None:
        if ENTRY <= pc < ENTRY_END:
            if pc in MARKS:
                self.marks.add(pc)
            return
        if pc == STOP:
            vm.emu_stop()
            return
        if pc not in LINKS:
            self.fail(vm, f"PC escaped the ordinary body and listed helper calls: {pc:#x}")
            return
        link = vm.reg_read(self.r[1])
        if link not in LINKS[pc]:
            self.fail(vm, f"helper reached from an unexpected link: {pc:#x}/{link:#x}")
            return
        a0 = vm.reg_read(self.r[10])
        n = DIAG_ARGS.get(a0, 0) if pc == DIAG else 1 if a0 == LOCK else 0
        if not n:
            self.fail(vm, f"unexpected helper argument: {pc:#x}/{a0:#x}")
            return
        self.events.append(Helper(pc, tuple(vm.reg_read(self.r[10 + i]) for i in range(n))))
        # Stop after the native JAL reaches the helper, before its body.
        self.link = link
        vm.emu_stop()

    def memory(self, vm, op: int, address: int, width: int, value: int, _user) -> None:
        if STACK <= address and address + width <= STACK + PAGE:
            return
        read = op == self.read_op
        if not (meta_lane(address, width) or (read and (address, width) in self.inv.rom_lanes)):
            self.fail(vm, f"unexpected native access {address:#x}/{width} at {vm.reg_read(self.pc):#x}")
            return
        value = int.from_bytes(vm.mem_read(address, width), "little") if read else value & ((1 << (8 * width)) - 1)
        self.events.append(Mem("r" if read else "w", address, width, value))

    def snapshot(self) -> State:
        return State(bytes(self.vm.mem_read(LOCK, len(FRESH))))

    def step(self, req: Request) -> _Result:
        self.inv.definition(req)
        self.events.clear()
        self.marks.clear()
        self.fault = None
        vm = self.vm
        for i in range(1, 32):
            vm.reg_write(self.r[i], 0x1BEB0010 + i * 17)
        for i, value in ((1, STOP), (2, STACK + 0xFC0), (3, 0x3E9013A8),
                         (10, req.kind), (11, int(req.selector))):
            vm.reg_write(self.r[i], value)
        saved = tuple(vm.reg_read(self.r[i]) for i in SAVED)
        entry = ENTRY
        for _ in range(4):  # at most three helper boundaries, then the ABI return
            self.link = None
            vm.emu_start(entry, STOP, count=4096)
            if self.fault is not None or self.link is None:
                break
            # Modeled helper result; continue at its validated live link.
            vm.reg_write(self.r[10], 0)
            entry = self.link
        need(self.fault is None, self.fault or "native bus")
        need(self.link is None and vm.reg_read(self.pc) == STOP, "native budget or invalid return")
        need(saved == tuple(vm.reg_read(self.r[i]) for i in SAVED), "native caller ABI changed")
        return _Result(vm.reg_read(self.r[10]), self.snapshot(), tuple(self.events), frozenset(self.marks))


@dataclass(frozen=True)
class Step:
    request: Request
    path: str
    returned: int  # a0 as a uint32 address word
    state: State
    trace: tuple[Event, ...]
    marks: frozenset[int]


def replay(inv: Inventory, lib: ct.CDLL, requests: Sequence[Request]) -> tuple[Step, ...]:
    """Fresh table, successful prefix from prior calls only. Preflight the whole history."""
    before, plans = State(), []
    for req in requests:
        plan = _plan(inv, before, req)
        plans.append((req, before, plan))
        before = plan.after
    native = _Native(inv)
    try:
        return _match(inv, native, _Hosted(inv, lib), plans)
    finally:
        native.close()


def _match(inv: Inventory, native: _Native, hosted: _Hosted,
           plans: Sequence[tuple[Request, State, _Plan]]) -> tuple[Step, ...]:
    need(native.snapshot().raw == bytes(hosted.memory) == FRESH, "fresh zero metadata")
    steps = []
    for req, before, plan in plans:
        detail = f"{inv.rom.pin.name}/{req.kind:#x}/{plan.path} after {before.count} entries"
        n, c = native.step(req), hosted.step(req)
        need(n.returned == c.returned == plan.returned, "return: " + detail)
        need(n.state == c.state == plan.after, "ordered table/high-water/raw lanes: " + detail)
        if n.trace != c.trace:
            i = next((i for i, (a, b) in enumerate(zip(n.trace, c.trace)) if a != b),
                     min(len(n.trace), len(c.trace)))
            raise AssertionError(f"trace: {detail}; first difference {i}: {n.trace[i:i+1]} vs {c.trace[i:i+1]}")
        need(n.trace[:3] == (TAKE, Mem("r", USED, 4, before.used), Mem("r", COUNT, 4, before.count)),
             "ordered metadata reads: " + detail)
        need(tuple(e for e in n.trace if isinstance(e, Helper)) == plan.calls, "helper args/order: " + detail)
        need(tuple(e for e in n.trace if isinstance(e, Mem) and e.op == "w") == plan.writes,
             "ordered writes/widths: " + detail)
        attempts = tuple(e for e in n.trace if isinstance(e, Mem) and e.address == ATTEMPTS)
        expected = () if plan.path == "hit" else (Mem("r", ATTEMPTS, 4, before.attempts), plan.writes[0])
        need(attempts == expected, "32-bit attempt read/write or hit side effect: " + detail)
        mark = {"first": FIRST_PC, "round-up": ROUND_PC, "aligned": COMMIT_PC,
                "hit": HIT_PC, "start-bound": START_REFUSE_PC}[plan.path]
        need(mark in n.marks and (START_REFUSE_PC in n.marks) == (plan.path == "start-bound")
             and QUOTA_PC not in n.marks, "native branch landmarks: " + detail)
        steps.append(Step(req, plan.path, n.returned, n.state, n.trace, n.marks))
    return tuple(steps)


def positive_trials(inv: Inventory, lib: ct.CDLL) -> tuple[tuple[Step, ...], ...]:
    defs = sorted(inv.definitions, key=lambda d: (d.size, d.kind))
    anchor, largest = defs[0].request, defs[-1].request
    # First hit and later hit after every ROM-defined kind. Fresh for each sequence.
    histories = [(anchor, d.request, d.request, anchor) for d in defs[1:]]
    histories += [(largest, anchor, largest, anchor)]  # nonzero cursor already aligned
    a, b, c = (d.request for d in defs[:3])
    histories += [(a, b, c, c, b, a)]  # three ordered entries and a middle hit
    return tuple(replay(inv, lib, requests) for requests in histories)


def _sums(weights: Sequence[int]) -> list[int]:
    sums = [0]
    for w in weights:
        sums += [p + w for p in sums]
    return sums


def _meet_in_middle(weights: Sequence[int], target: int) -> tuple[int, int, int]:
    """Independent counts of exact and bounded subsets, and maximal bounded sum."""
    mid = len(weights) // 2
    right = sorted(_sums(weights[mid:]))
    exact = bounded = best = 0
    for x in _sums(weights[:mid]):
        lim = target - x
        if lim < 0:
            continue
        i = bisect_right(right, lim)  # includes empty right subset
        exact += i - bisect_left(right, lim)
        bounded += i
        best = max(best, x + right[i - 1])
    return exact, bounded, best


@dataclass(frozen=True)
class Exhaustion:
    exact_full_subsets: int
    bounded_subsets: int
    max_rounded_bytes: int
    gap_to_pool: int
    max_entries: int
    total_rounded_bytes: int
    best_prefix: tuple[int, ...]  # actual ROM kinds, in a safe replay order


def exhaustion(inv: Inventory) -> Exhaustion:
    """For positive tag-0 rows only. Hits do not change any term of the sum."""
    ds = sorted(inv.definitions, key=lambda d: d.kind)
    need(len(ds) == 24 and all(d.tag == 0 and 0 < d.size <= POOL for d in ds), "unsupported profile")
    target = POOL // ALIGN
    weights = [align(d.size) // ALIGN for d in ds]
    ways, witness = [0] * (target + 1), [0] * (target + 1)
    ways[0] = 1
    for i, w in enumerate(weights):
        for s in range(target, w - 1, -1):  # each kind can be committed at most once
            if ways[s - w]:
                if not ways[s]:
                    witness[s] = witness[s - w] | (1 << i)
                ways[s] += ways[s - w]
    best = max(s for s, count in enumerate(ways) if count)
    exact, bounded, other_best = _meet_in_middle(weights, target)
    need((ways[target], sum(ways), best) == (exact, bounded, other_best), "subset proof cross-check")
    chosen = tuple(d.kind for i, d in enumerate(ds) if witness[best] & (1 << i))
    need(sum(w for i, w in enumerate(weights) if witness[best] & (1 << i)) == best, "subset witness")
    # Sorted cheapest weights minimize the sum at each fixed cardinality.
    cost = max_entries = 0
    for w in sorted(weights):
        cost += w
        if cost <= target:
            max_entries += 1
    need(sum(weights) > target and max_entries < CAP, "no quota route in this raw profile")
    return Exhaustion(exact, bounded, best * ALIGN, (target - best) * ALIGN, max_entries,
                      sum(weights) * ALIGN, chosen)


def boundary_trial(inv: Inventory, lib: ct.CDLL, proof: Exhaustion) -> tuple[Step, ...]:
    """Replay a maximal bounded prefix even if algebra proves no refusal route."""
    prefix = [Request.ordinary(k) for k in proof.best_prefix]
    need(bool(prefix), "nonempty bounded witness")
    if proof.exact_full_subsets:
        want = next(d.request for d in inv.definitions if d.kind not in proof.best_prefix)
        # New defined ID, then cached hit, then same still-uncached ID.
        return replay(inv, lib, [*prefix, want, prefix[0], want])
    return replay(inv, lib, [*prefix, prefix[0]])


def _trace_sha(trials: Sequence[Sequence[Step]]) -> str:
    payload = [[(s.request.kind, int(s.request.selector), s.path, s.returned, s.state.count,
                 s.state.used, s.state.attempts, s.state.ordered, sha(s.state.raw), s.trace,
                 sorted(s.marks)) for s in trial] for trial in trials]
    return sha(json.dumps(payload, separators=(",", ":")).encode())


def report(inv: Inventory, lib: ct.CDLL) -> dict:
    summary = inventory_report(inv)
    positive = positive_trials(inv, lib)
    proof = exhaustion(inv)
    boundary = boundary_trial(inv, lib, proof)
    n_start = sum(START_REFUSE_PC in s.marks for s in boundary)
    need(n_start == (2 if proof.exact_full_subsets else 0), "native refusal coverage differs from proof")
    summary.update(positive=dict(histories=len(positive),
                                 paths=dict(Counter(s.path for trial in positive for s in trial)),
                                 trace_sha256=_trace_sha(positive)),
                   exhaustion={**asdict(proof),
                               "start_bound_reachable": bool(proof.exact_full_subsets),
                               "native_start_bound_refusals": n_start,
                               "quota_reachable": False, "native_quota_refusals": 0,
                               "bounded_witness_trace_sha256": _trace_sha((boundary,))})
    return summary


def main() -> None:
    inventories = load_inventories()
    with TemporaryDirectory() as td:
        lib = load_reference(Path(td))
        result = {inv.rom.pin.name: report(inv, lib) for inv in inventories}
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
