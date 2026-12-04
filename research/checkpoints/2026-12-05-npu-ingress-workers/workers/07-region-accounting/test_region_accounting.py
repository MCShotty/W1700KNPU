import struct
import unittest

from region_accounting import (
    Accounting, BASE, Capture, Definition, Fixed, HEAP_END, Image, Inventory,
    Log, Owner, PLACED, Read, SIZE, TABLE_END, U32, audit, counter_delta, report,
)


def image(rows=(), *, count=None, attempts=0, used=0):
    # Fixture encoder, independently using the s5 offsets and little endian.
    data = bytearray(824)
    struct.pack_into('<I', data, 8, len(rows) if count is None else count)
    struct.pack_into('<II', data, 16, attempts, used)
    for i, row in enumerate(rows):
        struct.pack_into('<HHI', data, 24 + 8 * i, *row)
    return Image(bytes(data))


def capture(inventory, rows=(), **kw):
    return Capture(inventory, image(rows, **kw))


class DiagnosticTests(unittest.TestCase):
    def test_messages_registers_and_order(self):
        data = image([(0, 0xCAFE, 0x3E800000), (0xFFFF, 0, 0xFFFFFFFF),
                      (17, 0x1234, 0), (3, 0, 0x3E800020)],
                     count=0, attempts=0x76543210, used=0x12AB)
        calls = []
        replies = iter((0x12345678, 0xDEADC0DE, 0xFFFF0001))

        def helper(*args):
            calls.append(args)
            return next(replies)

        d = report(data, helper)
        self.assertEqual(calls, [
            (0x840048F4, 4, 0x8401B25C, 0x3E800000, 0x78000, 0x12AB),
            (0x840048F4, 4, 0x8401B28C, 0, 0, 0x3E800000),
            (0x840048F4, 4, 0x8401B28C, 1, 65535, 0xFFFFFFFF),
        ])
        self.assertEqual(d.events, (
            Read(0x84004F96, 0x3E901BE0, 4, 0x12AB),
            Log(0x84004FBC, calls[0][0], 4, calls[0][2:],
                'base:3e800000,total size:78000,current max use size:12ab\n', 0x12345678),
            Read(0x84004FDE, 0x3E901BE8, 4, 0x3E800000),
            Read(0x84004FD0, 0x3E901BE4, 2, 0),
            Log(0x84004FD6, calls[1][0], 4, calls[1][2:],
                'Idx=0,AddrType=0,baseaddr=3e800000\n', 0xDEADC0DE),
            Read(0x84004FDE, 0x3E901BF0, 4, 0xFFFFFFFF),
            Read(0x84004FD0, 0x3E901BEC, 2, 65535),
            Log(0x84004FD6, calls[2][0], 4, calls[2][2:],
                'Idx=1,AddrType=65535,baseaddr=ffffffff\n', 0xFFFF0001),
            Read(0x84004FDE, 0x3E901BF8, 4, 0),
        ))
        self.assertEqual((d.stop, d.probes, d.next_slot, d.steps, d.a0),
                         ('zero', 3, 0x3E901BF4, 54, 0x8401B28C))

    def test_every_termination_including_slot_99_and_full_cap(self):
        # Low 16 bits of PCs, independently extracted from s2 in path order.
        prolog = (0x4F8E, 0x4F92, 0x4F96, 0x4F98, 0x4F9A, 0x4F9E, 0x4FA2,
                  0x4FA6, 0x4FAA, 0x4FAC, 0x4FAE, 0x4FB0, 0x4FB2, 0x4FB4,
                  0x4FB8, 0x4FBC, 0x4FC0, 0x4FC2, 0x4FC6, 0x4FCA, 0x4FCE)
        probe = (0x4FDE, 0x4FE0, 0x4FE2, 0x4FE4, 0x4FE6, 0x4FE8)
        printed = (0x4FD0, 0x4FD4, 0x4FD6, 0x4FDA)
        epilog = (0x4FEA, 0x4FEC, 0x4FEE, 0x4FF0, 0x4FF2, 0x4FF4, 0x4FF6)

        def helper(_target, _argc, fmt, a1, _a2, _a3):
            return 0xF0010000 + a1 if fmt == 0x8401B28C else 7

        for prefix in range(101):
            with self.subTest(prefix=prefix):
                zero = prefix < 100
                data = image([(i + 1, 0xFFFF, 0 if i == prefix else BASE + i)
                              for i in range(100)], count=100 - prefix)
                d = report(data, helper)
                pcs = prolog + (probe + printed) * prefix + (probe if zero else ()) + epilog
                self.assertEqual(d.pcs, tuple(0x84000000 + pc for pc in pcs))
                self.assertEqual(d.steps, 34 + 10 * prefix if zero else 1028)
                self.assertEqual(d.probes, prefix + int(zero))
                self.assertEqual(d.next_slot, 0x3E901BE4 + 8 * prefix)
                self.assertEqual(d.stop, 'zero' if zero else 'limit')
                self.assertEqual(d.a0, 0x8401B28C if zero else 0xF0010063)
                accesses = [(0x3E901BE0, 4)]
                for i in range(prefix):
                    accesses.extend(((0x3E901BE8 + 8 * i, 4), (0x3E901BE4 + 8 * i, 2)))
                if zero:
                    accesses.append((0x3E901BE8 + 8 * prefix, 4))
                self.assertEqual([(e.address, e.width) for e in d.events if isinstance(e, Read)], accesses)
                self.assertEqual(sum(isinstance(e, Log) for e in d.events), 1 + prefix)

    def test_exact_normal_image_bounds(self):
        self.assertEqual(TABLE_END, 0x3E901F04)
        data = image()
        self.assertEqual(data.read(0x3E901F00, 4), 0)
        for addr, width in ((0x3E901BC8, 4), (0x3E901F04, 4), (0x3E901F02, 4),
                            (0x3E901BE5, 2), (0x3E901BE4, 1), (BASE, 4), (0x8401B25C, 4)):
            with self.subTest(addr=addr, width=width), self.assertRaisesRegex(ValueError, 'normal data'):
                data.read(addr, width)
        for raw in (bytes(823), bytes(825), bytearray(824)):
            with self.assertRaisesRegex(ValueError, '824-byte'):
                Image(raw)


class AccountingTests(unittest.TestCase):
    def test_empty_and_visible_but_uncounted_tail(self):
        inv = Inventory()
        empty = capture(inv)
        self.assertEqual(report(empty.image).steps, 34)
        self.assertEqual(audit(empty, inv), Accounting(0, 0, 0, (), ()))
        stale = capture(inv, [(0x19, 0, BASE)], count=0)
        self.assertEqual(sum(isinstance(e, Log) for e in report(stale.image).events), 2)
        self.assertEqual(audit(stale, inv).owners, ())

    def test_sparse_definitions_and_hidden_counted_owners(self):
        inv = Inventory((Definition(0x80, 1, 0, 3), Definition(0x81, 0, 1, 17),
                         Definition(0xFF, 0, 0, 1)))
        c = capture(inv, [(0x12, 0xAAAA, 0), (0x80, 3, BASE),
                          (0x81, 7, BASE + 16), (0xFF, 9, BASE + 64)],
                    used=65, attempts=5)
        self.assertEqual(report(c.image).probes, 1)
        expected = (Owner(1, 0x80, BASE, BASE + 3, False),
                    Owner(2, 0x81, BASE + 16, BASE + 33, False),
                    Owner(3, 0xFF, BASE + 64, BASE + 65, False))
        self.assertEqual(audit(c, inv), Accounting(4, 5, 65, expected, ((0, 0x12),)))
        # Used charges padding, not just the sum of region extents.
        self.assertEqual(sum(o.end - o.start for o in expected), 21)

    def test_native_miss_reset_and_attempt_wrap(self):
        inv = Inventory((Definition(1, 1, 0, 7), Definition(2, 1, 1, 3)))
        before = capture(inv, [(1, 0, BASE)], used=7, attempts=U32)
        after = capture(inv, [(1, 0, BASE), (3, 0, 0)])
        self.assertEqual(counter_delta(before, after, inv), (1, 1, -7))
        self.assertEqual(audit(after, inv).owners, audit(before, inv).owners)
        self.assertEqual(audit(after, inv).misses, ((1, 3),))
        overlap = capture(inv, [(1, 0, BASE), (3, 0, 0), (2, 0, BASE)], used=3)
        with self.assertRaisesRegex(ValueError, 'overlapping ownership'):
            audit(overlap, inv)

    def test_full_count_and_exact_heap_end(self):
        many = Inventory(tuple(Definition(k, 1, 2, 1) for k in range(100)))
        full = capture(many, [(k, 0, BASE + k) for k in range(100)], used=100, attempts=100)
        self.assertEqual(len(audit(full, many).owners), 100)
        self.assertEqual(report(full.image).stop, 'limit')
        inv = Inventory((Definition(1, 1, 0, SIZE - 2), Definition(2, 1, 2, 2)))
        exact = capture(inv, [(1, 0, BASE), (2, 0, HEAP_END - 2)], used=SIZE, attempts=2)
        self.assertEqual(audit(exact, inv).owners[-1], Owner(1, 2, HEAP_END - 2, HEAP_END, False))

    def test_start_limit_not_an_extent_check(self):
        inv = Inventory((Definition(1, 1, 0, SIZE - 1), Definition(2, 1, 2, 1)))
        initial = capture(inv, [(1, 0, BASE)], used=SIZE - 1, attempts=1)
        # A failed placement can still charge an attempt, without a record or cursor change.
        failed = capture(inv, [(1, 0, BASE)], used=SIZE - 1, attempts=2)
        self.assertEqual(counter_delta(initial, failed, inv), (0, 1, 0))
        bad_start = capture(inv, [(1, 0, BASE), (2, 0, HEAP_END - 1)], used=SIZE)
        self.assertEqual(report(bad_start.image).events[-2].text, 'Idx=1,AddrType=2,baseaddr=3e877fff\n')
        with self.assertRaisesRegex(ValueError, 'native start bound'):
            audit(bad_start, inv)
        over = Inventory((Definition(1, 1, 0, SIZE - 2), Definition(2, 1, 2, 3)))
        with self.assertRaisesRegex(ValueError, 'extent exceeds'):
            audit(capture(over, [(1, 0, BASE), (2, 0, HEAP_END - 2)], used=SIZE), over)
        huge = Inventory((Definition(1, 1, 0, U32),))
        with self.assertRaisesRegex(ValueError, 'extent exceeds'):
            audit(capture(huge, [(1, 0, BASE)], used=SIZE), huge)

    def test_inconsistent_count_cursor_kind_or_base(self):
        inv = Inventory((Definition(1, 1, 0, 32),))
        valid_row = (1, 0, BASE)
        for rows, kw, error in (
            ((), {'count': 101}, 'bounds'), ((), {'used': SIZE + 1}, 'bounds'),
            ([valid_row], {'used': 31}, 'cursor does not match'),
            ([valid_row, valid_row], {'used': 32}, 'duplicate'),
            ([(1, 0, BASE + 1)], {'used': 32}, 'wrong cached base'),
            ([(1, 0, HEAP_END)], {'used': 32}, 'wrong cached base'),
            ([(1, 0, 0)], {}, 'wrong cached base'),
            ([(2, 0, BASE)], {}, 'ordinary definition'),
            ([(0x100, 0, 0)], {}, 'non-ordinary'),
            ([(0x181, 0, BASE)], {}, 'non-ordinary'),
        ):
            with self.subTest(rows=rows, kw=kw), self.assertRaisesRegex(ValueError, error):
                audit(capture(inv, rows, **kw), inv)
        for definition in (Definition(0x100, 0, 0, 32), Definition(0x81, 1, 0, 32)):
            with self.assertRaisesRegex(ValueError, 'ordinary definition'):
                Inventory((definition,))


class InventoryTests(unittest.TestCase):
    defs = (Definition(0x19, 1, 0, 0x8010), Definition(0x89, 0, 1, 17))
    ring = 0x84060000
    windows = ((0x84060000, 0x84069000),)

    def placed(self, addr):
        return Inventory(self.defs, mode=PLACED, fixed=(Fixed(0x19, addr),),
                         fixed_windows=self.windows)

    def test_fixed_is_not_primary_usage(self):
        inv = self.placed(self.ring)
        rows = [(0x19, 0, self.ring), (0x89, 0, BASE)]
        a = audit(capture(inv, rows, used=17, attempts=2), inv)
        self.assertEqual(a, Accounting(2, 2, 17, (
            Owner(0, 0x19, self.ring, 0x84068010, True),
            Owner(1, 0x89, BASE, BASE + 17, False)), ()))
        self.assertEqual(audit(capture(inv, rows[:1]), inv).used, 0)
        with self.assertRaisesRegex(ValueError, 'reserved'):
            audit(capture(inv, [(0x19, 1, self.ring)]), inv)
        with self.assertRaisesRegex(ValueError, 'cursor does not match'):
            audit(capture(inv, rows[:1], used=0x8010), inv)

    def test_mixing_rejected_even_when_bytes_identical(self):
        native = Inventory(self.defs)
        alternate_defs = Inventory(self.defs + (Definition(0x7F, 1, 1, 5),))
        placed = self.placed(self.ring)
        relocated = self.placed(self.ring + 32)
        for src, dst in ((native, alternate_defs), (native, placed), (placed, relocated)):
            first, second = capture(src), capture(dst)
            self.assertEqual(first.image, second.image)
            self.assertEqual(report(first.image), report(second.image))
            with self.assertRaisesRegex(ValueError, 'inventory mismatch'):
                audit(first, dst)
            with self.assertRaisesRegex(ValueError, 'inventory mismatch'):
                counter_delta(first, second, src)

    def test_placement_bounds_and_separate_profile(self):
        with self.assertRaisesRegex(ValueError, 'no placements'):
            Inventory(self.defs, fixed=(Fixed(0x19, self.ring),))
        for addr in (BASE, self.ring + 1, self.ring + 0x2000, 0xFFFFFFE0):
            with self.subTest(addr=addr), self.assertRaisesRegex(ValueError, 'fixed extent'):
                self.placed(addr)
        for lo, hi in ((BASE, BASE + 32), (0x3E901BCC, TABLE_END)):
            with self.assertRaisesRegex(ValueError, 'external normal data window'):
                Inventory(self.defs, mode=PLACED, fixed_windows=((lo, hi),))
        with self.assertRaisesRegex(ValueError, 'overlapping'):
            Inventory(self.defs, mode=PLACED, fixed_windows=self.windows,
                      fixed=(Fixed(0x19, self.ring), Fixed(0x89, self.ring + 16)))
        with self.assertRaisesRegex(ValueError, 'normal SRAM bounds'):
            Inventory(self.defs, mode=PLACED, size=SIZE + 1)


if __name__ == '__main__':
    unittest.main()
