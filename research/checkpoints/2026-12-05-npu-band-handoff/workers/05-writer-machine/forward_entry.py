"""Pinned TX7/W22 RV32 CPU-only forward-entry trials (no device backend)."""
import argparse
from dataclasses import asdict, dataclass, field
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
from typing import Optional


PINS = {
    "W23_TX7": "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
    "W23_PARENT": "e9ca8ede0b929cd86617392c7fcecf0fddebf25596352abc0682759168069d54",
}
BASE = 0x84000000
ENTRY, BODY_END = 0x8400F1EA, 0x8400F528
CALL, LINK, RET = 0x84009EB6, 0x84009EBA, 0x8400F45E
LOGGER = 0x840048F4
LOG_CALLS = (0x8400F476, 0x8400F48A)
FORMATS = (0x8401CE74, 0x8401CE98)
CURRENT_WAIT, NEXT_WAIT, PREPARE = 0x8400F292, 0x8400F354, 0x8400F386
CURRENT_TICK, NEXT_TICK = 0x8400F2CC, 0x8400F37A
CURRENT_READS = (0x8400F28C, 0x8400F304)
NEXT_READS = (0x8400F34E, 0x8400F380)
MASK = 0xFFFFFFFF
RAM, RUN_FLAG = 0x3E900000, 0x3E9046F5
RX, STACK, POOL = 0x45000000, 0x46400000, 0x93000000
REQUEST = RX + 0x10
SP, FRAME = STACK + 0xF00, 0x60
BAND_OUT = SP + 0x2B  # The caller's byte, outside the callee frame.
FREE, HELD, CONTROL = 0x80000000, 0, 0x40800000
DELAY = 10000
ABI = (2, 3, 4, 8, 9, *range(18, 28))  # sp, gp, tp, s0..s11


class ContractError(ValueError):
    pass


def need(ok, message):
    if not ok:
        raise ContractError(message)


@dataclass(frozen=True)
class Image:
    role: str
    code: bytes = field(repr=False)
    sha: str = field(init=False)

    def __post_init__(self):
        need(self.role in PINS and type(self.code) is bytes, "expected named immutable full CODE")
        digest = sha256(self.code).hexdigest()
        need(digest == PINS[self.role], f"{self.role}: full CODE SHA-256 mismatch ({digest})")
        object.__setattr__(self, "sha", digest)

    def window(self, lo, hi):
        need(BASE <= lo < hi <= BASE + len(self.code), f"{self.role}: CODE window out of bounds")
        return self.code[lo - BASE:hi - BASE]


def load(role):
    path = os.environ.get(role)
    need(role in PINS and path, f"set {role} to its local full CODE file")
    return Image(role, Path(path).read_bytes())


def jal_edge(image, pc):
    word = int.from_bytes(image.window(pc, pc + 4), "little")
    need(word & 0xFFF == 0x0EF, f"{image.role}: not JAL ra at {pc:#x}")
    imm = (((word >> 31) << 20) | (word & 0xFF000)
           | ((word >> 9) & 0x800) | ((word >> 20) & 0x7FE))
    disp = (imm ^ 0x100000) - 0x100000
    return (pc + disp) & MASK, pc + 4


def attest(image):
    need(isinstance(image, Image), "expected a pinned Image")
    need(jal_edge(image, CALL) == (ENTRY, LINK), "native forward edge/link changed")
    for call in LOG_CALLS:
        need(jal_edge(image, call) == (LOGGER, call + 4), "native logger edge changed")
    need(image.window(RET, RET + 2) == b"\x82\x80", "expected native c.jr ra")
    return sha256(image.window(ENTRY, BODY_END)).hexdigest()


@dataclass(frozen=True)
class Band:
    capacity: int
    ring_ptr: int
    work_ptr: int
    cursor: int
    stats_ptr: int
    dma_ptr: int
    ring: int
    work: int
    stats: int
    dma: int
    dma_index: int


BANDS = (
    Band(512, 0x3E9021EC, 0x3E901F38, 0x3E903978, 0x3E901F04, 0x3E904700,
         0x46000000, 0xA6100000, 0x3E903000, 0x47000000, 7),
    Band(1024, 0x3E90459C, 0x3E902ABC, 0x3E9021F4, 0x3E901F18, 0x3E9046FC,
         0x46010000, 0xE6200000, 0x3E903200, 0x47001000, 31),
)
IDLE_CURSORS = (17, 39)


@dataclass(frozen=True)
class Request:
    band: int
    tag: int
    code11: int
    meta7: int
    flag: int


def decode_request(w0, w2):
    need(0 <= w0 <= MASK and 0 <= w2 <= MASK, "expected two u32 request words")
    return Request((w0 >> 25) & 1, (w0 >> 26) & 15, (w0 >> 14) & 0x7FF,
                   (w2 >> 24) & 0x7F, w2 >> 31)


def work_fields(request, a0, a1, a2):
    """(offset, u32) in native store order, not numerical offset order."""
    enc = 0x0FFF0008 if request.code11 == 0x7FF else (request.code11 << 16) | 8
    return ((0x24, 0x210000 | (request.tag << 8) | request.meta7),
            (0x20, ((a2 << 16) & MASK) | 0x180 | (request.flag << 2)),
            (0x28, enc), (0x30, a0), (0x34, a1 & 0xFFF))


@dataclass(frozen=True)
class Fixture:
    w0: int
    w2: int
    index: int
    old_id: int
    rx_word16: int
    # 0: available at entry. 1/2: clean model slot with a scheduled offer
    # after that many completed delays. None: no offer, must not continue.
    current: Optional[int] = 0
    next: Optional[int] = 0

    def __post_init__(self):
        req = decode_request(self.w0, self.w2)
        need(0 <= self.index < BANDS[req.band].capacity, "cursor outside selected ring")
        need(0 <= self.old_id < 4096 and 0 <= self.rx_word16 <= 0xFFFF
             and 0 < (self.rx_word16 & 0xFFF) <= 0x800, "ill-formed modeled RX arguments")
        need(self.current in (0, 1, 2, None) and self.next in (0, 1, 2, None),
             "unsupported offer schedule")

    @property
    def args(self):
        return POOL + self.old_id * 0x800, self.rx_word16, self.old_id, REQUEST, BAND_OUT


CASES = {
    "ready-0": Fixture(0xE8496355, 0xD3219C07, 17, 0x823, 0xA06C),
    "ready-1": Fixture(0x56C6D234, 0x041800FF, 39, 0x87F, 0x0231),
    "wrap-0": Fixture(0x81FFC03F, 0x00007F00, 511, 0x803, 0xB140),
    "wrap-1": Fixture(0xFFFFF121, 0xFF00BABE, 1023, 0x87F, 0xE7FF),
    "current-0": Fixture(0xE8496355, 0xD3219C07, 23, 0x834, 0x4090, current=2),
    "next-0": Fixture(0x81FFC03F, 0x00007F00, 511, 0x815, 0x0140, next=1),
    "both-1": Fixture(0xFFFFF121, 0xFF00BABE, 1023, 0x86D, 0x03A1, current=1, next=1),
    "pending-current": Fixture(0xE8496355, 0xD3219C07, 17, 0x823, 0xA06C, current=None),
    "pending-next": Fixture(0x56C6D234, 0x041800FF, 39, 0x87F, 0x0231, next=None),
}


@dataclass(frozen=True)
class RingLocation:
    band: int
    ring_base: int
    work_base: int
    index: int
    next_index: int
    slot: int
    next_slot: int
    work: int


def locate(band, ring, work, index):
    capacity = BANDS[band].capacity
    need(0 <= index < capacity, "observed invalid cursor")
    nxt = (index + 1) % capacity
    return RingLocation(band, ring, work, index, nxt, ring + 16 * index,
                        ring + 16 * nxt, work + 128 * index)


@dataclass(frozen=True)
class Access:
    pc: int
    op: str
    addr: int
    width: int
    value: int


@dataclass(frozen=True)
class Offer:
    pc: int
    kind: str
    addr: int
    before: int
    after: int


@dataclass(frozen=True)
class Log:
    call: int
    link: int
    fmt: int
    cpuindex: int
    dmaindex: int


@dataclass(frozen=True)
class Plan:
    where: RingLocation
    stop: str
    pc: int
    events: tuple
    delays: tuple


def initial_counter(band, kind):
    return (13 if kind == "current" else 41) + 10 * band


def plan_for(case):
    """Evidence-based access oracle. Never supplies guest read or return values."""
    req = decode_request(case.w0, case.w2)
    n = req.band
    b = BANDS[n]
    where = locate(n, b.ring, b.work, case.index)
    events = []
    delays = [0, 0]

    def r(off, addr, value, width=4):
        events.append(Access(BASE + off, "r", addr, width, value))

    def w(off, addr, value, width=4):
        events.append(Access(BASE + off, "w", addr, width, value))

    def end(stop, pc):
        return Plan(where, stop, pc, tuple(events), tuple(delays))

    for attempt in range((case.current or 0) + 1):
        r(0xF2CC if attempt else 0xF1F0, REQUEST, case.w0)
        r(0xF2E0 if attempt else 0xF266, REQUEST + 8, case.w2)
        r((0xF26C, 0xF2E6)[n], b.ring_ptr, b.ring)
        r((0xF270, 0xF2E8)[n], b.work_ptr, b.work)
        r((0xF278, 0xF2F0)[n], b.cursor, case.index, 2)
        w((0xF286, 0xF2FE)[n], BAND_OUT, n, 1)
        r(CURRENT_READS[n] - BASE, where.slot + 4, FREE if attempt == case.current else HELD)
        if attempt == case.current:
            break
        if case.current is None:
            return end("pending-current", CURRENT_WAIT)
        r(0xF296, RUN_FLAG, 0, 1)
        if attempt == 0:
            r((0xF46A, 0xF47C)[n], b.dma_ptr, b.dma)
            r((0xF474, 0xF488)[n], b.dma + 0xC, b.dma_index)
            events.append(Log(LOG_CALLS[n], LOG_CALLS[n] + 4, FORMATS[n], case.index, b.dma_index))
        count = initial_counter(n, "current") + attempt
        r((0xF2B2, 0xF48E)[n], b.stats_ptr, b.stats)
        r(0xF2BA, b.stats + 0x158, count)
        w(0xF2C4, b.stats + 0x158, count + 1)
        delays[0] += DELAY
        if attempt + 1 == case.current:
            events.append(Offer(CURRENT_TICK, "current", where.slot + 4, HELD, FREE))

    for attempt in range((case.next or 0) + 1):
        r((0xF348, 0xF37C)[n], b.ring_ptr, b.ring)
        r(NEXT_READS[n] - BASE, where.next_slot + 4, FREE if attempt == case.next else HELD)
        if attempt == case.next:
            break
        if case.next is None:
            return end("pending-next", NEXT_WAIT)
        r(0xF354, RUN_FLAG, 0, 1)
        count = initial_counter(n, "next") + attempt
        r((0xF362, 0xF498)[n], b.stats_ptr, b.stats)
        r(0xF36A, b.stats + 0x188, count)
        w(0xF372, b.stats + 0x188, count + 1)
        delays[1] += DELAY
        if attempt + 1 == case.next:
            events.append(Offer(NEXT_TICK, "next", where.next_slot + 4, HELD, FREE))

    for off, (field_offset, value) in zip((0xF3AE, 0xF3B6, 0xF3CA, 0xF3DA, 0xF3DE),
                                          work_fields(req, *case.args[:3])):
        w(off, where.work + field_offset, value)
    w(0xF3E8, where.slot, where.work & 0x1FFFFFFF)
    w(0xF3EA, where.slot + 8, 0)
    w(0xF3EE, where.slot + 4, CONTROL)
    r(0xF3F0, where.slot + 4, CONTROL)
    r((0xF4C8, 0xF4EA)[n], b.cursor, case.index, 2)
    store = (0xF520, 0xF514) if where.next_index == 0 else (0xF4DE, 0xF500)
    w(store[n], b.cursor, where.next_index, 2)
    return end("returned", LINK)


def area_at(areas, addr, width):
    for base, area in areas.items():
        i = addr - base
        if 0 <= i <= len(area) - width:
            return area, i
    raise ContractError(f"outside fixture memory: {addr:#x}/{width}")


def put(areas, addr, value, width=4):
    area, i = area_at(areas, addr, width)
    area[i:i + width] = value.to_bytes(width, "little")


def get(areas, addr, width=4):
    area, i = area_at(areas, addr, width)
    return int.from_bytes(area[i:i + width], "little")


def seed(case, where):
    sizes = {RAM: 0x5000, RX: 0x1000, STACK: 0x1000}
    for b in BANDS:
        sizes.update({b.ring: b.capacity * 16, b.work: b.capacity * 128, b.dma: 0x1000})
    areas = {base: bytearray(b"\xA7") * size for base, size in sizes.items()}
    put(areas, RX + 4, 0x800)  # modeled caller frame after RX re-arm
    put(areas, RX + 8, POOL + ((case.old_id + 1) % 4096) * 0x800)
    put(areas, REQUEST, case.w0)
    put(areas, REQUEST + 8, case.w2)
    put(areas, RUN_FLAG, 0, 1)
    for n, b in enumerate(BANDS):
        for i in range(b.capacity):
            struct.pack_into("<4I", areas[b.ring], i * 16, (b.work + 128 * i) & 0x1FFFFFFF,
                             HELD, 0x01010000 | i, 0xBEEF1000 | i)
        for ptr, val in ((b.ring_ptr, b.ring), (b.work_ptr, b.work), (b.stats_ptr, b.stats),
                         (b.dma_ptr, b.dma), (b.dma + 0xC, b.dma_index),
                         (b.stats + 0x158, initial_counter(n, "current")),
                         (b.stats + 0x188, initial_counter(n, "next"))):
            put(areas, ptr, val)
        put(areas, b.cursor, case.index if n == where.band else IDLE_CURSORS[n], 2)
    if case.current == 0:
        put(areas, where.slot + 4, FREE)
    if case.next == 0:
        put(areas, where.next_slot + 4, FREE)
    return areas


@dataclass(frozen=True)
class Receipt:
    stop: str
    pc: int
    last_native: int
    ra: int
    a0: Optional[int]
    abi_ok: Optional[bool]
    args: tuple
    request_words: tuple
    request: Request
    where: RingLocation
    delay_stores: tuple
    band_byte: int
    cursors: tuple
    slot_words: tuple
    next_control: int
    work_words: tuple
    events: tuple = field(repr=False)


def trial(image, case):
    """Execute the native forward body. Only the logger is a call boundary."""
    attest(image)
    p = plan_for(case)
    initial = seed(case, p.where)
    import unicorn as u
    from unicorn import riscv_const as rv

    vm = u.Uc(u.UC_ARCH_RISCV, u.UC_MODE_RISCV32)
    regs = tuple(getattr(rv, f"UC_RISCV_REG_X{i}") for i in range(32))
    pc_reg = rv.UC_RISCV_REG_PC
    vm.mem_map(BASE, (len(image.code) + 4095) & ~4095, u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.mem_write(BASE, image.code)
    need(bytes(vm.mem_read(ENTRY, BODY_END - ENTRY)) == image.window(ENTRY, BODY_END),
         "loaded forward body differs from pinned CODE")
    readonly = {RX, *(b.dma for b in BANDS)}
    for base, data in initial.items():
        vm.mem_map(base, len(data), u.UC_PROT_READ if base in readonly else u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_write(base, bytes(data))
    for i in range(1, 32):
        vm.reg_write(regs[i], 0x1BEB0010 + 17 * i)
    for i, value in ((1, LINK), (2, SP), (3, 0x3E9013A8), *zip(range(10, 15), case.args)):
        vm.reg_write(regs[i], value)

    def reg(i):
        return vm.reg_read(regs[i]) & MASK

    def peek(addr, width=4):
        # Host snapshot of local RAM backing; not a second guest/bus access.
        return int.from_bytes(vm.mem_read(addr, width), "little")

    abi_entry = tuple(map(reg, ABI))
    args_entry = tuple(map(reg, range(10, 15)))
    events, recent_owner = [], {}
    delay_counts = [0, 0]
    authorized = {}
    if case.current in (1, 2):
        authorized[CURRENT_TICK] = ("current", p.where.slot + 4, 0, case.current)
    if case.next in (1, 2):
        authorized[NEXT_TICK] = ("next", p.where.next_slot + 4, 1, case.next)
    last = pause = fault = None
    visits, prepared = 0, False

    def expected():
        return p.events[len(events)] if len(events) < len(p.events) else None

    def emit(event):
        need(event == expected(), f"event {len(events)}: wanted {expected()!r}, got {event!r}")
        events.append(event)

    def on_code(cpu, pc, size, _):
        nonlocal last, pause, visits, prepared
        if pc == LOGGER:
            # Beginning of the out-of-scope native logger, not its execution.
            need(last in LOG_CALLS and reg(1) == last + 4, "logger without native link")
            emit(Log(last, reg(1), reg(10), reg(11), reg(12)))
            pause = "log"
            cpu.emu_stop()
            return
        if pc == p.pc:
            need(expected() is None, f"premature boundary at {pc:#x}: next was {expected()!r}")
            n = p.where.band
            if p.stop == "returned":
                need(last == RET and reg(1) == LINK and prepared, "not the native forward return")
            elif p.stop == "pending-current":
                need(last == (0x8400F28E, 0x8400F306)[n]
                     and recent_owner.get(p.where.slot + 4) == HELD and not prepared,
                     "not an ungranted current wait")
            else:
                need(last == (0x8400F350, 0x8400F382)[n]
                     and recent_owner.get(p.where.next_slot + 4) == HELD and not prepared,
                     "not an ungranted next wait")
            pause = p.stop
            cpu.emu_stop()
            return
        need(ENTRY <= pc < BODY_END and size in (2, 4), f"unexpected code at {pc:#x}")
        visits += 1
        need(visits <= 180000, "forward instruction budget exceeded")
        offer = expected()
        if isinstance(offer, Offer) and pc == offer.pc:
            need(pc in authorized, "offer without a pre-authorized clean slot")
            kind, addr, which, loops = authorized.pop(pc)
            need(delay_counts[which] == DELAY * loops and recent_owner.get(addr) == HELD,
                 "offer before observed hold and completed delay")
            before = peek(addr)
            need(offer == Offer(pc, kind, addr, before, FREE) and before == HELD, "wrong offer target/state")
            cpu.mem_write(addr, FREE.to_bytes(4, "little"))
            emit(Offer(pc, kind, addr, before, peek(addr)))
        if pc == PREPARE:
            cur, nxt = p.where.slot + 4, p.where.next_slot + 4
            need(not prepared and p.stop == "returned"
                 and all(recent_owner.get(a, 0) & 0x80000000 for a in (cur, nxt)),
                 "refusing to start construction without both native availability reads")
            prepared = True
        if pc == 0x8400F3AE:
            need(prepared, "construction entered without observed admission")
        last = pc

    def on_mem(_cpu, kind, addr, width, value, _):
        op = "r" if kind == u.UC_MEM_READ else "w"
        if SP - FRAME <= addr < SP:
            need(width == 4 and addr % 4 == 0 and addr + width <= SP, "bad callee frame access")
            if last in (0x8400F2C8, 0x8400F376):
                i = int(last == 0x8400F376)
                need(op == "w" and addr == SP - FRAME + (0x14, 0x18)[i]
                     and value & MASK == DELAY - 1 - (delay_counts[i] % DELAY), "bad delay loop")
                delay_counts[i] += 1
            return
        e = expected()
        need(isinstance(e, Access) and (last, op, addr, width) == (e.pc, e.op, e.addr, e.width),
             f"unexpected data access at {last!r}: {(op, hex(addr), width)}, wanted {e!r}")
        observed = peek(addr, width) if op == "r" else value & ((1 << (width * 8)) - 1)
        emit(Access(last, op, addr, width, observed))
        if last in CURRENT_READS + NEXT_READS:
            recent_owner[addr] = observed

    def guarded(hook):
        def invoke(cpu, *args):
            nonlocal fault
            if fault is None:
                try:
                    hook(cpu, *args)
                except Exception as exc:
                    fault = exc
                    cpu.emu_stop()
        return invoke

    vm.hook_add(u.UC_HOOK_CODE, guarded(on_code))
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, guarded(on_mem))
    start = ENTRY
    while True:
        pause = None
        vm.emu_start(start, 0, count=180001)
        if fault is not None:
            raise fault
        pc = vm.reg_read(pc_reg) & MASK
        if pause == "log":
            need(pc == LOGGER, "logger hook failed to stop at entry")
            # A leaf diagnostic sink: no memory effects and no register changes
            # except resuming at the link from the *executed* JAL.
            start = events[-1].link
        else:
            need(pause == p.stop and pc == p.pc, f"no valid boundary, stopped at {pc:#x}")
            break
    need(tuple(delay_counts) == p.delays, "native delay store count mismatch")
    need(not authorized, "a scheduled offer was not reached")
    if pause == "returned":
        abi_ok = tuple(map(reg, ABI)) == abi_entry
        need(abi_ok and reg(10) == 0, "native success did not return zero with preserved ABI")
    else:
        abi_ok = None

    # Check retired effects and canaries independently of seeing write hooks.
    wanted = {a: bytearray(data) for a, data in initial.items()}
    for e in p.events:
        if isinstance(e, Access) and e.op == "w":
            put(wanted, e.addr, e.value, e.width)
        if isinstance(e, Offer):
            put(wanted, e.addr, e.after)
    actual = {a: bytes(vm.mem_read(a, len(data))) for a, data in wanted.items()}
    for addr, data in wanted.items():
        if addr == STACK:
            lo, hi = SP - STACK - FRAME, SP - STACK
            need(actual[addr][:lo] == data[:lo] and actual[addr][hi:] == data[hi:], "caller stack collateral")
        else:
            need(actual[addr] == data, f"retired memory effect mismatch in area {addr:#x}")

    def read_event(addr):
        return next(e.value for e in reversed(events) if isinstance(e, Access) and e.op == "r" and e.addr == addr)

    words = read_event(REQUEST), read_event(REQUEST + 8)
    request = decode_request(*words)
    b = BANDS[request.band]
    where = locate(request.band, read_event(b.ring_ptr), read_event(b.work_ptr), read_event(b.cursor))
    need(where == p.where and get(actual, BAND_OUT, 1) == where.band, "measured ring/byte mismatch")
    return Receipt(pause, pc, last, reg(1), reg(10) if pause == "returned" else None, abi_ok,
                   args_entry, words, request, where, tuple(delay_counts), get(actual, BAND_OUT, 1),
                   tuple(get(actual, b.cursor, 2) for b in BANDS),
                   tuple(get(actual, where.slot + off) for off in (0, 4, 8, 12)),
                   get(actual, where.next_slot + 4),
                   tuple(get(actual, where.work + off) for off in (0x24, 0x20, 0x28, 0x30, 0x34)),
                   tuple(events))


def compact(receipt, trace=False):
    report = asdict(receipt)
    events = report.pop("events")
    report["trace_sha256"] = sha256(json.dumps(events, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    report["cpu_accesses"] = sum(isinstance(e, Access) for e in receipt.events)
    report["modeled_boundaries"] = [asdict(e) for e in receipt.events if not isinstance(e, Access)]
    if trace:
        report["events"] = events
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", choices=PINS, help="default: both full CODE images")
    parser.add_argument("--case", choices=CASES, help="default: the entire fixture matrix")
    parser.add_argument("--trace", action="store_true", help="include ordered synthetic data/model trace")
    args = parser.parse_args()
    roles = (args.image,) if args.image else tuple(PINS)
    names = (args.case,) if args.case else tuple(CASES)
    runs, report = {}, {"entry": ENTRY, "native_call_site": CALL, "native_link": LINK, "images": {}}
    for role in roles:
        image = load(role)
        body = attest(image)
        runs[role] = {name: trial(image, CASES[name]) for name in names}
        report["images"][role] = {"code_sha256": image.sha, "forward_sha256": body,
                                    "cases": {k: compact(v, args.trace) for k, v in runs[role].items()}}
    if len(roles) == 2:
        need(runs[roles[0]] == runs[roles[1]], "independent native receipts differ")
        report["equal_native_receipts"] = True
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
