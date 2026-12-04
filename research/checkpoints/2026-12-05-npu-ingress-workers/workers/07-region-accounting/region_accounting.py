"""Offline 4f8e trace and separate, inventory-bound region accounting."""
from dataclasses import dataclass
from typing import Callable

META = 0x3E901BCC
COUNT, ATTEMPTS, USED, TABLE = (META + n for n in (8, 16, 20, 24))
CAP, STRIDE = 100, 8
TABLE_END = TABLE + CAP * STRIDE
IMAGE_BYTES = TABLE_END - META
BASE, SIZE = 0x3E800000, 0x78000
HEAP_END = BASE + SIZE
U32 = 0xFFFFFFFF

HELPER = 0x840048F4
HEADER, ROW = 0x8401B25C, 0x8401B28C
HEADER_FMT = "base:%x,total size:%x,current max use size:%x\n"
ROW_FMT = "Idx=%d,AddrType=%d,baseaddr=%x\n"

# s2 instruction addresses, including the JALs but not the helper bodies.
_ENTRY = (
    0x84004F8E, 0x84004F92, 0x84004F96, 0x84004F98, 0x84004F9A,
    0x84004F9E, 0x84004FA2, 0x84004FA6, 0x84004FAA, 0x84004FAC,
    0x84004FAE, 0x84004FB0, 0x84004FB2, 0x84004FB4, 0x84004FB8,
    0x84004FBC, 0x84004FC0, 0x84004FC2, 0x84004FC6, 0x84004FCA, 0x84004FCE,
)
_PROBE = (0x84004FDE, 0x84004FE0, 0x84004FE2, 0x84004FE4, 0x84004FE6, 0x84004FE8)
_ROW = (0x84004FD0, 0x84004FD4, 0x84004FD6, 0x84004FDA)
_EXIT = (0x84004FEA, 0x84004FEC, 0x84004FEE, 0x84004FF0, 0x84004FF2, 0x84004FF4, 0x84004FF6)


def _uint(value, bits=32):
    return type(value) is int and 0 <= value < (1 << bits)


@dataclass(frozen=True)
class Image:
    """Exactly [META,TABLE_END), in RV32 little-endian byte order."""
    data: bytes

    def __post_init__(self):
        if type(self.data) is not bytes or len(self.data) != IMAGE_BYTES:
            raise ValueError("expected immutable 824-byte normal data image")

    def read(self, address: int, width: int) -> int:
        if (not _uint(address) or type(width) is not int or width not in (2, 4)
                or address % width or not META <= address <= TABLE_END - width):
            raise ValueError("read outside aligned normal data image")
        offset = address - META
        return int.from_bytes(self.data[offset:offset + width], "little")


@dataclass(frozen=True)
class Read:
    pc: int
    address: int
    width: int
    value: int


@dataclass(frozen=True)
class Log:
    pc: int
    target: int
    argc: int
    args: tuple[int, int, int, int]
    text: str
    reply: int


@dataclass(frozen=True)
class Diagnostic:
    pcs: tuple[int, ...]
    events: tuple[Read | Log, ...]
    probes: int
    next_slot: int          # s1 before its caller value is restored
    stop: str               # "zero" or "limit"
    a0: int

    @property
    def steps(self):
        return len(self.pcs)


LogHelper = Callable[[int, int, int, int, int, int], int]


def report(image: Image, helper: LogHelper | None = None) -> Diagnostic:
    """Model s2 from raw bytes; no layout validation, even for printed addresses."""
    pcs, events = list(_ENTRY), []

    def load(pc, address, width):
        value = image.read(address, width)
        events.append(Read(pc, address, width, value))
        return value

    def emit(pc, fmt_pointer, fmt, x, y, z):
        args = (fmt_pointer, x, y, z)
        reply = 0 if helper is None else helper(HELPER, 4, *args)
        if not _uint(reply):
            raise ValueError("helper result must be an RV32 a0 word")
        events.append(Log(pc, HELPER, 4, args, fmt % (x, y, z), reply))
        return reply

    used = load(0x84004F96, USED, 4)
    emit(0x84004FBC, HEADER, HEADER_FMT, BASE, SIZE, used)

    slot, stop = TABLE, "limit"
    for index in range(CAP):
        pcs.extend(_PROBE)
        address = load(0x84004FDE, slot + 4, 4)
        a0 = ROW                       # executed even on a zero base
        if address == 0:
            stop = "zero"
            break
        pcs.extend(_ROW)
        kind = load(0x84004FD0, slot, 2)
        slot += STRIDE
        a0 = emit(0x84004FD6, ROW, ROW_FMT, index, kind, address)
    pcs.extend(_EXIT)
    return Diagnostic(tuple(pcs), tuple(events), index + 1, slot, stop, a0)


NATIVE = "native-ordinary"
PLACED = "s5-placement-oracle"


def _overlap(lo, hi, other_lo, other_hi):
    return lo < other_hi and other_lo < hi


@dataclass(frozen=True)
class Definition:
    kind: int
    selector: int
    tag: int
    size: int

    @property
    def alignment(self):
        return {0: 32, 1: 16}.get(self.tag, 1)


@dataclass(frozen=True)
class Fixed:
    kind: int
    address: int
    reserved: int = 0


@dataclass(frozen=True)
class Inventory:
    """Pinned, out-of-band configuration, not discovered from the cache.

    The placed profile is a separate synthetic s5 replay; fixed windows are
    caller-declared normal *data* ranges, not evidence of physical backing.
    """
    definitions: tuple[Definition, ...] = ()
    mode: str = NATIVE
    base: int = BASE
    size: int = SIZE
    fixed: tuple[Fixed, ...] = ()
    fixed_windows: tuple[tuple[int, int], ...] = ()

    def __post_init__(self):
        object.__setattr__(self, "definitions", tuple(self.definitions))
        object.__setattr__(self, "fixed", tuple(self.fixed))
        object.__setattr__(self, "fixed_windows", tuple(tuple(w) for w in self.fixed_windows))
        if self.mode not in (NATIVE, PLACED):
            raise ValueError("unsupported inventory mode")
        if (not _uint(self.base) or not _uint(self.size) or self.base % 32
                or not BASE <= self.base < self.base + self.size <= HEAP_END):
            raise ValueError("primary pool outside supported normal SRAM bounds")
        if self.mode == NATIVE and (self.base != BASE or self.size != SIZE
                                    or self.fixed or self.fixed_windows):
            raise ValueError("native inventory requires the original pool and no placements")

        defs = {}
        for d in self.definitions:
            # Only the small ordinary IDs in s4; not a replacement dispatcher.
            if (not _uint(d.kind, 8) or d.selector != int(d.kind <= 0x80)
                    or d.kind in defs or not _uint(d.tag, 8)
                    or not _uint(d.size) or d.size == 0
                    or (self.mode == PLACED and d.tag not in (0, 1))):
                raise ValueError("invalid or duplicate ordinary definition")
            defs[d.kind] = d

        for lo, hi in self.fixed_windows:
            if (not _uint(lo) or not _uint(hi) or not 0 < lo < hi
                    or _overlap(lo, hi, META, TABLE_END)
                    or _overlap(lo, hi, self.base, self.base + self.size)):
                raise ValueError("invalid external normal data window")
        prev, spans = set(), []
        if len(self.fixed) > CAP:
            raise ValueError("too many placements")
        for p in self.fixed:
            if (not _uint(p.kind, 8) or p.kind not in defs or p.kind in prev
                    or p.reserved != 0 or not _uint(p.address) or p.address == 0):
                raise ValueError("invalid or duplicate placement")
            d = defs[p.kind]
            end = p.address + d.size
            if (p.address % d.alignment or end > U32
                    or not any(lo <= p.address < end <= hi for lo, hi in self.fixed_windows)
                    or any(_overlap(p.address, end, lo, hi) for lo, hi in spans)):
                raise ValueError("fixed extent outside safe normal bounds or overlapping")
            prev.add(p.kind)
            spans.append((p.address, end))


@dataclass(frozen=True)
class Capture:
    inventory: Inventory
    image: Image


@dataclass(frozen=True)
class Owner:
    index: int
    kind: int
    start: int
    end: int
    fixed: bool


@dataclass(frozen=True)
class Accounting:
    count: int
    attempts: int
    used: int
    owners: tuple[Owner, ...]
    misses: tuple[tuple[int, int], ...]    # (index, kind) of native zero records


def audit(capture: Capture, inventory: Inventory) -> Accounting:
    """Validate a quiescent counted prefix, not its printability or liveness."""
    if capture.inventory != inventory:
        raise ValueError("region inventory mismatch")
    image = capture.image
    count, attempts, used = (image.read(n, 4) for n in (COUNT, ATTEMPTS, USED))
    if count > CAP or used > inventory.size:
        raise ValueError("count or cursor outside supported bounds")
    native = inventory.mode == NATIVE
    defs = {d.kind: d for d in inventory.definitions}
    fixed = {p.kind: p.address for p in inventory.fixed}
    cursor, seen, owners, misses = 0, set(), [], []
    for index in range(count):
        slot = TABLE + STRIDE * index
        kind, address = image.read(slot, 2), image.read(slot + 4, 4)
        if kind > 0xFF or kind in seen:
            raise ValueError(f"record {index}: non-ordinary or duplicate kind")
        seen.add(kind)
        if not native and image.read(slot + 2, 2) != 0:
            raise ValueError(f"record {index}: nonzero reserved halfword")
        d = defs.get(kind)
        if d is None:
            if not native or address != 0:
                raise ValueError(f"record {index}: not backed by an ordinary definition")
            cursor = 0                  # s3 miss commits zero base AND zero cursor
            misses.append((index, kind))
            continue
        pinned = kind in fixed
        if pinned:
            start = fixed[kind]
            end = start + d.size         # validated against fixed windows in Inventory
        else:
            align = d.alignment
            start = inventory.base + ((cursor + align - 1) // align) * align
            end = start + d.size
            if native and start > HEAP_END - 2:
                raise ValueError(f"record {index}: native start bound")
            if end > inventory.base + inventory.size:
                raise ValueError(f"record {index}: extent exceeds normal pool")
            cursor = end - inventory.base
        if address != start:
            raise ValueError(f"record {index}: wrong cached base")
        if any(_overlap(start, end, o.start, o.end) for o in owners):
            raise ValueError(f"record {index}: overlapping ownership")
        owners.append(Owner(index, kind, start, end, pinned))
    if cursor != used:
        raise ValueError("cursor does not match counted replay")
    return Accounting(count, attempts, used, tuple(owners), tuple(misses))


def counter_delta(before: Capture, after: Capture, inventory: Inventory) -> tuple[int, int, int]:
    """Count and cursor differences, and modular attempt difference; not a call count."""
    b, a = audit(before, inventory), audit(after, inventory)
    return a.count - b.count, (a.attempts - b.attempts) & U32, a.used - b.used
