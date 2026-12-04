"""Ordinary W23 CPU schedules and an independent store/call/final-state oracle.

The fixture layout and initially available ownership words follow s14. No fixture
is changed by the host between its first and last guest instruction.
"""

from dataclasses import dataclass

from native_image import U32, need, signed

RAM, GP = 0x3e900000, 0x3e9013a8
SRC, TABLE, STACK = 0x46000000, 0x46200000, 0x46400000
SP, STACK_BYTES = STACK + 0x3e00, 0x4000
OUT = (0x46600000, 0x46610000)
TXWI = (0x46800000, 0x46900000)
PORT = (0x47a00000, 0x47a01000)
RXREG, LOCK = 0x1fb50908, 0x1ec03000
BAND_MASK = (511, 1023)
TARGETS, HEADERS = (0x3e9021ec, 0x3e90459c), (0x3e901f38, 0x3e902abc)
BAND_CUR, PORT_PTR = (0x3e903978, 0x3e9021f4), (0x3e904700, 0x3e9046fc)
STATS, STAT_PTR = (RAM + 0x3000, RAM + 0x3200, RAM + 0x3400), (0x3e901f04, 0x3e901f18, 0x3e901f08)
RX_BASE, RX_CUR = RAM + 0x1f28, GP + 0x3d4
POOL_BASE, POOL_NEXT, FAILS = RAM + 0x2ab8, RAM + 0x1bb4, RAM + 0x46d4
POOL, FIRST_FREE, CAPACITY = 0x93000000, 250, 256
HART, LOCK_ID = 2, 19
GRANT = LOCK + 4 * LOCK_ID
ACQUIRE, RELEASE = GRANT + 0x180, GRANT + 0x200
REGIONS = (("ram", RAM, 0x6000), ("rx", SRC, 0x10000), ("ids", TABLE, 0x1000),
           ("locks", LOCK, 0x1000), ("rx-index", RXREG & ~0xfff, 0x1000),
           ("band-ports", PORT[0], 0x2000),
           *((f"out{b}", a, 0x4000) for b, a in enumerate(OUT)),
           *((f"txwi{b}", a, 0x20000) for b, a in enumerate(TXWI)))
# These are the only legal accesses to the fixture's register pages.
REGISTER_REGIONS = {"locks", "rx-index", "band-ports"}
REGISTER_ACCESSES = {("r", GRANT, 4), ("w", ACQUIRE, 4), ("w", RELEASE, 4),
                     *(("w", RXREG + 16 * b, 4) for b in (0, 1)),
                     *(("w", a + 8, 4) for a in PORT)}


@dataclass(frozen=True)
class Schedule:
    ring: int
    band: int
    start: int
    band_start: int
    ready: int
    budget: int
    free: int

    def __post_init__(self):
        need(self.ring in (0, 1) and self.band in (0, 1) and 0 <= self.start < 1024
             and 0 <= self.band_start <= BAND_MASK[self.band] and 0 <= self.ready < 1024
             and 0 < self.budget <= U32 and 0 <= self.free < CAPACITY - 1,
             "Outside ordinary fixture domain")


S = Schedule
SCENES = {
    "no-input-r0": S(0, 0, 13, 17, 0, 9, 8),
    "no-input-r1": S(1, 1, 29, 41, 0, 9, 8),
    "one-r0": S(0, 0, 11, 37, 1, 1, 3),
    "one-r1-wrap-cross": S(1, 0, 1023, 511, 1, 1, 2),
    "partial-r0-cross": S(0, 1, 1019, 1021, 5, 4, 7),
    "partial-r1-drain": S(1, 1, 1019, 1020, 7, 9, 9),
    "eight-r0-wrap": S(0, 0, 1019, 508, 8, 8, 9),
    "eight-plus-partial-r0": S(0, 1, 1022, 1017, 11, 13, 18),
    "eight-plus-partial-r1": S(1, 1, 1019, 1020, 9, 9, 10),
    "two-batches": S(0, 1, 1022, 1017, 16, 16, 18),
    "empty-r0": S(0, 1, 12, 17, 1, 9, 0),
    "empty-r1-wrap": S(1, 1, 1023, 1023, 1, 1, 0),
    "empty-on-eighth": S(1, 0, 1021, 509, 10, 10, 7),
    "empty-after-eight": S(0, 0, 0, 1, 12, 12, 8),
    "budget-cap": S(1, 1, 995, 1000, 130, 147, 140),
}


def region_at(a, n):
    for name, base, size in REGIONS:
        if base <= a and a + n <= base + size:
            return name, a - base
    return None


class Fixture:
    def __init__(self, original=None):
        fill = {"rx": 0x73, "out0": 0x49, "out1": 0x49, "txwi0": 0xa5, "txwi1": 0xa5}
        self.data = {name: bytearray(original[name]) if original is not None else
                     bytearray([fill.get(name, 0)]) * size for name, _, size in REGIONS}

    def read(self, a, n=4):
        name, off = region_at(a, n)
        return int.from_bytes(self.data[name][off:off + n], "little")

    def put(self, a, value, n=4):
        name, off = region_at(a, n)
        self.data[name][off:off + n] = value.to_bytes(n, "little")

    def freeze(self):
        return {name: bytes(data) for name, data in self.data.items()}


def slot(ring, index):
    return SRC + ring * 0x8000 + 32 * index


def fixture(s):
    m = Fixture()
    for ring in (0, 1):
        for index in range(1024):
            m.put(slot(ring, index) + 4, 0x800)
            m.put(slot(ring, index) + 8, POOL + (ring * 1024 + index) * 2048)
        for index in range(BAND_MASK[ring] + 1):
            m.put(OUT[ring] + 16 * index + 4, 0x80000000)
        for a, val, n in (
            (TARGETS[ring], OUT[ring], 4), (HEADERS[ring], TXWI[ring], 4),
            (PORT_PTR[ring], PORT[ring], 4), (PORT[ring] + 8, 0xf00dcafe, 4),
            (PORT[ring] + 12, 77 + ring, 4), (RXREG + 16 * ring, 0x71551715, 4),
            (BAND_CUR[ring], s.band_start if ring == s.band else 29, 2),
            (RX_CUR + 4 * ring, s.start if ring == s.ring else 23, 4),
            (RX_BASE + 4 * ring, slot(ring, 0), 4),
        ):
            m.put(a, val, n)
    for k in range(s.ready):
        a = slot(s.ring, (s.start + k) % 1024)
        field = (0x7ff, 0x42, 0, 0x11)[k % 4]
        m.put(a + 4, 0x80000000 | ((67 + 19 * k) % 1500 + 1))
        m.put(a + 16, (((3 + k) % 16) << 26) | (s.band << 25) | (field << 14) | 9)
        m.put(a + 24, (((0xc2 + 5 * k) & 255) << 24) | 0x12345)
    for a, stats in zip(STAT_PTR, STATS):
        m.put(a, stats)
    for i in range(CAPACITY):
        m.put(TABLE + 2 * i, 4096 + i, 2)
    for a, val, n in (
        (POOL_BASE, POOL, 4), (POOL_NEXT, FIRST_FREE, 2), (RAM + 0x1bb8, 0x93, 4),
        (GP - 0x7e8, CAPACITY, 4), (GP + 0x7dc, TABLE, 4),
        (GP + 0x7ec, (FIRST_FREE + s.free + 1) % CAPACITY, 2),
        (GRANT, 0x10200, 4), (FAILS, 0xfffffffd, 4),
    ):
        m.put(a, val, n)
    return m.freeze()


def oracle(s, initial):
    """Produce all expected stores and call boundaries, plus the complete final memory."""
    m = Fixture(initial)
    accepted = min(s.ready, s.budget, 128, s.free)
    empty = int(accepted == s.free and accepted < min(s.ready, s.budget, 128))
    consumed = accepted + empty
    out, local_band = s.band_start, 0
    events = [("outer-entry", s.ring, s.budget)]

    def store(a, v, n=4):
        events.append(("w", a, n, v))
        m.put(a, v, n)

    def bump(a):
        store(a, (m.read(a) + 1) & U32)

    for k in range(consumed):
        index = (s.start + k) % 1024
        a = slot(s.ring, index)
        bump(STATS[s.ring] + 0x104)
        events.extend([("call", "pop"), ("model", "mhartid", HART)])
        store(ACQUIRE, (HART << 8) | 0x40)
        ticket = U32
        if k < accepted:
            bump(GP + 0x7f0)
            bump(STATS[2] + 0x50)
            pos = (FIRST_FREE + k) % CAPACITY
            ticket = signed(m.read(TABLE + 2 * pos, 2), 16) & U32
            store(POOL_NEXT, (pos + 1) % CAPACITY, 2)
        else:
            bump(STATS[2] + 0x54)
        store(RELEASE, HART << 8)
        events.append(("return", "pop", ticket))

        packet, length = m.read(a + 8), m.read(a + 4) & 0xffff
        if k < accepted:
            store(a + 8, ((POOL + (ticket << 11)) & 0x3fffffff) | 0x80000000)
        else:
            bump(STATS[s.ring] + 0x54)
            bump(FAILS)
        store(a + 4, 0x800)
        if k < accepted:
            old = signed((((packet - POOL) & U32) >> 11) & 0xffff, 16) & U32
            events.append(("call", "forward", packet, length, old, a + 16, "band_out", local_band))
            local_band = s.band
            events.append(("w", "band_out", 1, local_band))
            w0, w2 = m.read(a + 16), m.read(a + 24)
            info = (w0 >> 14) & 0x7ff
            t = TXWI[s.band] + 128 * out
            store(t + 0x24, 0x210000 | (((w0 >> 26) & 15) << 8) | ((w2 >> 24) & 127))
            store(t + 0x20, ((old << 16) | ((w2 >> 31) << 2) | 0x180) & U32)
            store(t + 0x28, ((0xfff if info == 0x7ff else info) << 16) | 8)
            store(t + 0x30, packet)
            store(t + 0x34, length & 0xfff)
            d = OUT[s.band] + 16 * out
            store(d, t & 0x1fffffff)
            store(d + 8, 0)
            store(d + 4, 0x40800000)
            out = (out + 1) & BAND_MASK[s.band]
            store(BAND_CUR[s.band], out, 2)
            events.append(("return", "forward", 0, local_band))

        full = (k + 1) % 8 == 0
        if full or k + 1 == consumed:
            store(RXREG + 16 * s.ring, index)
            successes = min(k + 1, accepted) - (k // 8) * 8
            if full or successes:
                events.append(("call", "publish", local_band, successes))
                store(PORT[local_band] + 8, out)
                events.append(("return", "publish", local_band))
    store(RX_CUR + 4 * s.ring, (s.start + consumed) % 1024)
    events.append(("outer-return", int(consumed != 0)))
    return events, m.freeze()
