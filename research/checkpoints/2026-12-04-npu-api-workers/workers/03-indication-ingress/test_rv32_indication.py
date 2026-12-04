"""Host-only trace differential: proposal vs manual RV32 assembly projection.

Run as: python3 test_rv32_indication.py ./librvind.so
No native binary, project imports, device, or simulated IRQ. See README.
"""
import ctypes as C
from pathlib import Path
import sys
import unittest

D = 0x3E900000
STATS_P, IND_P, IDX, PHASE = (D + n for n in (0x1F18, 0x2AA0, 0x1FD4, 0x4590))
SPECIAL_P, ROOTS = D + 0x458C, D + 0x1FDC
TACK_P, PACK_P, GATE = D + 0x4610, D + 0x2A9C, D + 0x3908
CREDIT_IDX, ORIGIN, CREDIT_P, CRSTATS_P = (D + n for n in (0x1F40, 0x2CE4, 0x4634, 0x1F08))
# IND, SPECIAL, BANK, RECYCLE and PORT match the s2 fixture's addresses.
IND, SPECIAL, STATION = 0x45000000, 0x45100000, 0x45200000
BANK, RECYCLE, PORT = 0x47400000, 0x47500000, 0x47600000
STATS, CRSTATS = 0x47700000, 0x47701000  # synthetic counter objects


class Image:
    def __init__(self):
        self.mem, self.trace, self.patches = {}, [], []

    def clone(self):
        dst = Image()
        dst.mem, dst.patches = self.mem.copy(), self.patches[:]
        return dst

    def put(self, addr, width, value):
        for i, byte in enumerate(value.to_bytes(width, 'little')):
            self.mem[(addr + i) & 0xffffffff] = byte

    def peek(self, addr, width):
        # Unmapped accesses fail, rather than silently reading a ready value.
        return int.from_bytes(bytes(self.mem[(addr + i) & 0xffffffff]
                                    for i in range(width)), 'little')

    def load(self, addr, width=4):
        value = self.peek(addr, width)
        self.trace.append(('load', addr, width, value))
        return value

    def store(self, addr, width, value):
        self.peek(addr, width)
        self.trace.append(('store', addr, width, value))
        self.put(addr, width, value)

    def delay(self, iterations):
        if iterations != 100 or not self.patches:
            raise ValueError('unexpected generation retry')
        self.trace.append(('delay', iterations))
        patch = self.patches.pop(0)
        if patch is not None:
            # Scripted late generation publication at the single reread seam.
            self.put(patch[0], 1, patch[1])

    def mmio(self, addr, value):
        if addr not in (PORT, PORT + 0x108):
            raise ValueError(f'unexpected write port {addr:#x}')
        self.trace.append(('mmio', addr, 4, value))


def assembly_projection(m):
    """Instruction-derived oracle. Stack and opaque descriptor work omitted.

    Unlike the C chunk loop, this follows the per-record loop at c5f6/c666
    and notes when it enters or leaves a five-record block. All other events
    are the observable front-end accesses, in order.
    """
    r, w = m.load, m.store

    def inc(addr):
        w(addr, 4, (r(addr) + 1) % (1 << 32))

    def credit(link):
        at = r(CREDIT_IDX, 2)
        origin, base, stats = r(ORIGIN), r(CREDIT_P), r(CRSTATS_P)
        w(base + at * 2, 2, ((link - origin) % (1 << 32) // 128) % 65536)
        w(CREDIT_IDX, 2, (at + 1) % 8192)
        if stats:
            inc(stats + 64)

    count_addr = r(STATS_P) + 0x144
    previous = r(count_addr)
    pos = r(IDX)
    w(count_addr, 4, (previous + 1) % (1 << 32))
    head = r(IND_P) + pos * 8
    wanted = r(PHASE, 1)
    seen = r(head + 4) // (1 << 29)
    if seen != wanted:
        return 1
    inc(r(STATS_P) + 0x148)
    if pos == 1535:
        w(PHASE, 1, (seen + 1) % 8)

    lo, hi = r(head), r(head + 4)
    selector, start, count = lo % 4096, lo // 65536 % 4096, hi % 8192
    p = (pos, seen, lo, hi, selector, start, count)
    if count:
        m.trace.append(('begin', p))
    for ordinal in range(count):
        ticket = (start + ordinal) % 4096
        gen, low_index = divmod(ticket, 1024)
        base = r(SPECIAL_P)
        group, lane = divmod(selector, 8)
        station = selector != 1024
        subscript = low_index
        if station:
            base = r(ROOTS + 4 * group)
            subscript += lane * 1024
        addr = base + subscript * 8
        meta = r(addr + 4)
        if meta // (1 << 24) == 255:
            m.delay(100)
            if station:
                addr = r(ROOTS + 4 * group) + subscript * 8
            meta = r(addr + 4)
        tail = False
        if meta // (1 << 24) == gen:
            first_link = link = r(addr)
            size = meta // 16 % 2048
            e = (ordinal, ticket, gen, int(station), subscript, addr, first_link, meta, size)
            for record in range(size):
                slot = record % 5
                if slot == 0:
                    ctrl = (1 << 30) + link % (1 << 30)
                    data = ctrl + (1 << 30)
                    m.trace.append(('block', p, e, (link, ctrl, data, record,
                                                     min(size - record, 5))))
                if slot == 4:
                    credit(link)
                    link = r(ctrl + 120)
            tail = size % 5 != 0
        else:
            inc(r(STATS_P) + 0x14C)
        w(addr + 7, 1, 255)
        if (ordinal + 1) % 4 == 0:
            m.mmio(r(TACK_P), ticket * 65536 + selector)
        if tail:
            credit(link)
    if count % 4:
        m.mmio(r(TACK_P), ticket * 65536 + selector)
    if count:
        m.trace.append(('end', p))
    w(IDX, 4, (pos + 1) % 1536)
    gate = (r(GATE, 1) + 1) % 256
    w(GATE, 1, gate)
    if gate >= 128:
        m.mmio(r(PACK_P) + 8, pos)
        w(GATE, 1, 0)
    return 0


V, U8, U16, U32 = C.c_void_p, C.c_uint8, C.c_uint16, C.c_uint32


def words(names):
    return [(name, U32) for name in names.split()]


class Layout(C.Structure):
    _fields_ = words('stats_ptr primary_base_ptr primary_index primary_phase '
                     'special_base_ptr station_roots ticket_ack_ptr primary_ack_ptr '
                     'primary_ack_count credit_index credit_origin credit_ring_ptr credit_stats_ptr')


class Primary(C.Structure):
    _fields_ = words('index phase word0 word1 selector first_ticket ticket_count')


class Address(C.Structure):
    _fields_ = words('ordinal ticket generation table_kind table_row addr word0 word1 record_count')


class Block(C.Structure):
    _fields_ = words('raw_address control_address record_address first_record record_count')


L8, L16, L32 = (C.CFUNCTYPE(ty, V, U32) for ty in (U8, U16, U32))
S8, S16, S32 = (C.CFUNCTYPE(None, V, U32, ty) for ty in (U8, U16, U32))
Delay = C.CFUNCTYPE(None, V, U32)
Scope = C.CFUNCTYPE(None, V, C.POINTER(Primary))
Consume = C.CFUNCTYPE(None, V, C.POINTER(Primary), C.POINTER(Address), C.POINTER(Block))


class Bus(C.Structure):
    _fields_ = [('ctx', V), ('load8', L8), ('load16', L16), ('load32', L32),
                ('store8', S8), ('store16', S16), ('store32', S32),
                ('retry_delay', Delay), ('mmio_write32', S32)]


class Consumer(C.Structure):
    _fields_ = [('ctx', V), ('begin_primary', Scope),
                ('consume_block', Consume), ('end_primary', Scope)]


def snapshot(ptr):
    value = ptr.contents
    return tuple(getattr(value, name) for name, _ in value._fields_)


def proposal(lib, image):
    errors, callbacks = [], []

    def bind(prototype, fn, fallback=None):
        def run(_ctx, *args):
            if not errors:
                try:
                    return fn(*args)
                except Exception as exc:
                    errors.append(exc)  # ctypes would otherwise swallow it
            return fallback
        cb = prototype(run)
        callbacks.append(cb)
        return cb

    bus = Bus(None,
              bind(L8, lambda a: image.load(a, 1), 0),
              bind(L16, lambda a: image.load(a, 2), 0),
              bind(L32, image.load, 0),
              bind(S8, lambda a, v: image.store(a, 1, v)),
              bind(S16, lambda a, v: image.store(a, 2, v)),
              bind(S32, lambda a, v: image.store(a, 4, v)),
              bind(Delay, image.delay), bind(S32, image.mmio))
    consumer = Consumer(None,
                        bind(Scope, lambda p: image.trace.append(('begin', snapshot(p)))),
                        bind(Consume, lambda p, e, b: image.trace.append(
                            ('block', snapshot(p), snapshot(e), snapshot(b)))),
                        bind(Scope, lambda p: image.trace.append(('end', snapshot(p)))))
    layout = Layout.in_dll(lib, 'rvind_8400c284_layout')
    result = lib.rvind_step(C.byref(layout), C.byref(bus), C.byref(consumer))
    if errors:
        raise errors[0]
    return result


def fixture(index, phase, gate, credit_stats=True):
    m = Image()
    for loc, val in ((STATS_P, STATS), (IND_P, IND), (IDX, index),
                     (SPECIAL_P, SPECIAL), (TACK_P, PORT), (PACK_P, PORT + 0x100),
                     (ORIGIN, BANK), (CREDIT_P, RECYCLE),
                     (CRSTATS_P, CRSTATS if credit_stats else 0),
                     (STATS + 0x144, 0), (STATS + 0x148, 0), (STATS + 0x14C, 0)):
        m.put(loc, 4, val)
    if credit_stats:
        m.put(CRSTATS + 0x40, 4, 0)
    m.put(PHASE, 1, phase)
    m.put(GATE, 1, gate)
    m.put(CREDIT_IDX, 2, 8191)
    for i in range(1536):
        header(m, i, 0, 0xe0000000)
    for i in range(8192):
        m.put(RECYCLE + 2 * i, 2, 0xffff)
    return m


def header(m, index, lo, hi):
    m.put(IND + 8 * index, 4, lo)
    m.put(IND + 8 * index + 4, 4, hi)


def raw_block(n):
    return BANK + 128 * n


def address_row(m, selector, ticket, gen, count, block_id, extra=0):
    if selector == 0x400:
        base, lane = SPECIAL, 0
    else:
        base, lane = STATION, selector & 7
        m.put(ROOTS + 4 * (selector >> 3), 4, base)
    addr = base + 8 * (lane * 1024 + (ticket & 1023))
    m.put(addr, 4, raw_block(block_id))
    m.put(addr + 4, 4, (gen << 24) | (count << 4) | extra)
    return addr


def events(image, kind):
    return [event for event in image.trace if event[0] == kind]


def mmio(image):
    return [(a, v) for _, a, _, v in events(image, 'mmio')]


class Vectors(unittest.TestCase):
    def twins(self, fixture_image):
        return fixture_image.clone(), fixture_image.clone()

    def step(self, pair, expected):
        c_img, ref_img = pair
        c_img.trace.clear()
        ref_img.trace.clear()
        got, want = proposal(LIB, c_img), assembly_projection(ref_img)
        self.assertEqual(got, expected)
        self.assertEqual(got, want)
        self.assertEqual(c_img.trace, ref_img.trace)
        self.assertEqual(c_img.mem, ref_img.mem)
        self.assertEqual(c_img.patches, ref_img.patches)
        return c_img

    def test_empty_phase_miss_and_matching_zero_count(self):
        # Same cold-fill bytes, two different incoming phase states.
        m = self.step(self.twins(fixture(31, 0, 127)), 1)
        self.assertEqual(events(m, 'store'), [('store', STATS + 0x144, 4, 1)])
        self.assertEqual((mmio(m), events(m, 'block')), ([], []))
        self.assertEqual((m.peek(IDX, 4), m.peek(GATE, 1)), (31, 127))
        m = self.step(self.twins(fixture(31, 7, 127)), 0)
        self.assertEqual((mmio(m), events(m, 'begin'), events(m, 'block')),
                         ([(PORT + 0x108, 31)], [], []))
        self.assertEqual((m.peek(IDX, 4), m.peek(GATE, 1)), (32, 0))
        self.assertFalse(any(e[1] == SPECIAL_P for e in events(m, 'load')))

    def test_s2_checkpoint_front_end(self):
        for index, phase in ((31, 3), (1535, 7)):
            for mode in ('valid', 'primary-miss', 'address-miss'):
                with self.subTest(index=index, mode=mode):
                    seed = fixture(index, phase, 127)
                    hi = (((phase + (mode == 'primary-miss')) % 8) << 29) | 1
                    header(seed, index, 0x04150400, hi)
                    addr = address_row(seed, 0x400, 0x415, 1 + (mode == 'address-miss'), 2, 3)
                    miss = mode == 'primary-miss'
                    m = self.step(self.twins(seed), int(miss))
                    good = mode == 'valid'
                    self.assertEqual(mmio(m), [] if miss else
                                     [(PORT, 0x04150400), (PORT + 0x108, index)])
                    self.assertEqual(m.peek(IDX, 4), index if miss else (index + 1) % 1536)
                    self.assertEqual(m.peek(PHASE, 1), (phase + (index == 1535 and not miss)) % 8)
                    self.assertEqual(m.peek(addr + 7, 1), 1 if miss else 255)
                    self.assertEqual(m.peek(RECYCLE + 2 * 8191, 2), 3 if good else 0xffff)
                    self.assertEqual(m.peek(CREDIT_IDX, 2), 0 if good else 8191)
                    blocks = events(m, 'block')
                    self.assertEqual([v[3] for v in blocks],
                                     [(0x47400180, 0x47400180, 0x87400180, 0, 2)] if good else [])
                    self.assertEqual(m.peek(STATS + 0x14C, 4), int(mode == 'address-miss'))
                    self.assertEqual(events(m, 'delay'), [])

    def test_station_six_tickets_wrap_and_credit_order(self):
        seed = fixture(17, 3, 126)
        lo, hi = 0x2ffda02b, 0x73fe2006  # non-address bits must not leak into the ack
        header(seed, 17, lo, hi)
        tickets = (0xffd, 0xffe, 0xfff, 0, 1, 2)
        sizes, ids = (5, 6, 0, 2, 1, 4), (10, 11, 30, 13, 14, 15)
        rows = [address_row(seed, 0x2b, t, t >> 10, n, i, 0x005b800b)
                for t, n, i in zip(tickets, sizes, ids)]
        seed.put(raw_block(10) + 0x78, 4, raw_block(16))  # terminal link still read
        seed.put(raw_block(11) + 0x78, 4, raw_block(12))  # second block of six records
        m = self.step(self.twins(seed), 0)
        self.assertEqual(mmio(m), [(PORT, 0x0000002b), (PORT, 0x0002002b)])
        self.assertEqual([(e[1], e[4], b[3], b[4], b[0]) for _, _, e, b in events(m, 'block')],
                         [(0xffd, 4093, 0, 5, raw_block(10)),
                          (0xffe, 4094, 0, 5, raw_block(11)),
                          (0xffe, 4094, 5, 1, raw_block(12)),
                          (0, 3072, 0, 2, raw_block(13)),
                          (1, 3073, 0, 1, raw_block(14)),
                          (2, 3074, 0, 4, raw_block(15))])
        self.assertTrue(all(p[2:4] == (lo, hi) for _, p, _, _ in events(m, 'block')))
        self.assertIn(('load', rows[2], 4, raw_block(30)), m.trace)  # matching zero span
        invalidations = {a + 7: j for j, a in enumerate(rows)}
        order = []
        for op, a, width, value in (e for e in m.trace if e[0] in ('store', 'mmio')):
            if op == 'mmio':
                order.append(('ack', value))
            elif width == 1 and a in invalidations:
                order.append(('invalidate', invalidations[a]))
            elif width == 2 and RECYCLE <= a < RECYCLE + 16384:
                order.append(('credit', value))
        self.assertEqual(order, [('credit', 10), ('invalidate', 0),
                                 ('credit', 11), ('invalidate', 1), ('credit', 12),
                                 ('invalidate', 2), ('invalidate', 3), ('ack', 0x2b),
                                 ('credit', 13), ('invalidate', 4), ('credit', 14),
                                 ('invalidate', 5), ('credit', 15), ('ack', 0x2002b)])
        for a in rows:
            self.assertEqual(m.peek(a + 4, 4), 0xff000000 | (seed.peek(a + 4, 4) & 0xffffff))
        for j in range(6):
            self.assertEqual(m.peek(RECYCLE + 2 * ((8191 + j) % 8192), 2), 10 + j)
        for here, nxt in ((10, 16), (11, 12)):
            slot = (8191 + here - 10) % 8192
            self.assertLess(m.trace.index(('store', RECYCLE + 2 * slot, 2, here)),
                            m.trace.index(('load', raw_block(here) + 0x78, 4, raw_block(nxt))))
        self.assertEqual((m.peek(CREDIT_IDX, 2), m.peek(CRSTATS + 0x40, 4)), (5, 6))

    def test_generation_reread_once_both_tables_and_exact_batch(self):
        for selector in (0x400, 0x401):
            with self.subTest(selector=selector):
                seed = fixture(10, 2, 0, credit_stats=False)
                header(seed, 10, (0x3fe << 16) | selector, (2 << 29) | 4)
                rows = [address_row(seed, selector, 0x3fe + j, g, 1, 20 + j)
                        for j, g in enumerate((255, 255, 2, 1))]
                seed.patches = [(rows[0] + 7, 0), None]
                m = self.step(self.twins(seed), 0)
                reads = [e[1] for e in events(m, 'load')]
                self.assertEqual(reads.count(SPECIAL_P), 4)
                self.assertEqual(reads.count(ROOTS + 4 * (selector >> 3)),
                                 0 if selector == 0x400 else 6)
                self.assertEqual([reads.count(a + 4) for a in rows], [2, 2, 1, 1])
                self.assertEqual([reads.count(a) for a in rows], [1, 0, 0, 1])
                self.assertEqual(events(m, 'delay'), [('delay', 100), ('delay', 100)])
                self.assertEqual([e[1] for _, _, e, _ in events(m, 'block')], [0x3fe, 0x401])
                self.assertEqual([m.peek(a + 7, 1) for a in rows], [255] * 4)
                self.assertEqual(m.peek(STATS + 0x14c, 4), 2)
                self.assertEqual(m.peek(CREDIT_IDX, 2), 1)
                self.assertEqual(mmio(m), [(PORT, (0x401 << 16) | selector)])

    def test_primary_ack_after_128_matching_primaries(self):
        seed = fixture(1472, 7, 0)
        for i in range(64):
            header(seed, i, 0, 0)  # after the primary index wraps, expected phase is 0
        pair = self.twins(seed)
        for i in range(128):
            m = self.step(pair, 0)
            self.assertEqual(mmio(m), [(PORT + 0x108, 63)] if i == 127 else [])
            self.assertEqual(m.peek(GATE, 1), (i + 1) % 128)
        self.assertEqual((m.peek(IDX, 4), m.peek(PHASE, 1)), (64, 0))
        self.assertEqual((m.peek(STATS + 0x144, 4), m.peek(STATS + 0x148, 4)), (128, 128))
        self.assertEqual(m.peek(CREDIT_IDX, 2), 8191)


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit(f'usage: {sys.argv[0]} ./librvind.so')
    LIB = C.CDLL(str(Path(sys.argv[1]).resolve()))
    LIB.rvind_step.argtypes = [C.POINTER(Layout), C.POINTER(Bus), C.POINTER(Consumer)]
    LIB.rvind_step.restype = C.c_int
    unittest.main(argv=[sys.argv[0]], verbosity=2)
