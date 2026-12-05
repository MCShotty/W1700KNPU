"""Standard-library tests; all observations below are offline test data."""

import struct
import unittest
from dataclasses import replace

import w26_extent as w


def ram_with(image, *stores):
    buf = bytearray(image.ram)
    for addr, fmt, value in stores:
        struct.pack_into(fmt, buf, addr - w.RAM, value)
    return replace(image, ram=bytes(buf))


def prepare_last(boot, **overrides):
    args = dict(limit=0x7000, consumer=0x6ffb, available=3,
                raw_a0=0xa5c36fff, stats=False)
    args.update(overrides)
    return w.prepare_fresh_cpu(boot, **args)


class ExtentTests(unittest.TestCase):
    def setUp(self):
        self.boot = w.synthetic_boot(limit=0x7000)

    def test_fresh_regular_projection(self):
        boot = self.boot
        self.assertEqual(boot.read(w.GP + 0x7dc, 4), boot.table_at)
        self.assertNotEqual(boot.read(w.GP + 0x7e0, 4), boot.table_at)
        self.assertEqual((boot.read(w.PROD, 2), boot.read(w.CONS, 2)), (0, 0))
        end = w.GUARD + 0xe000
        self.assertEqual(boot.table[w.GUARD:end], struct.pack('<28672H', *range(0x7000)))
        self.assertEqual(boot.table[:w.GUARD], b'\xa5' * w.GUARD)
        self.assertEqual(boot.table[end:], b'\x5a' * (w.TABLE_BYTES - end))

    def test_edge_matrix_against_handwritten_trace_and_snapshot(self):
        cases = w.edge_cases(self.boot)
        self.assertEqual(len(cases), 4)
        for slot, old, nxt in (("penultimate", 0x6ffe, 0x6fff), ("last", 0x6fff, 0)):
            for stats in (False, True):
                with self.subTest(slot=slot, stats=stats):
                    case = cases[slot, stats]
                    ptr = w.STATS if stats else 0
                    stat_addr = w.STATS + 0x4c
                    before = ram_with(self.boot, (w.PROD, '<H', old), (w.CONS, '<H', old - 4),
                                      (w.COUNT, '<I', 0xffffffff), (w.PTR, '<I', ptr),
                                      (stat_addr, '<I', 0xffffffff))
                    self.assertEqual(case.before, before)
                    self.assertEqual(case.raw_a0, 0xa5c36fff)
                    target = before.table_at + 2 * old
                    trace = [["r", w.PROD, 2, old], ["r", w.LIMIT, 4, 0x7000],
                             ["r", w.TAB, 4, before.table_at], ["r", w.COUNT, 4, 0xffffffff],
                             ["r", w.PTR, 4, ptr], ["w", target, 2, 0x6fff],
                             ["w", w.COUNT, 4, 0], ["w", w.PROD, 2, nxt]]
                    if stats:
                        trace.extend([["r", stat_addr, 4, 0xffffffff], ["w", stat_addr, 4, 0]])
                    after = ram_with(before, (w.PROD, '<H', nxt), (w.COUNT, '<I', 0),
                                     (stat_addr, '<I', 0 if stats else 0xffffffff))
                    storage = bytearray(before.table)
                    struct.pack_into('<H', storage, w.GUARD + 2 * old, 0x6fff)
                    after = replace(after, table=bytes(storage))
                    changes = ([(w.PROD, 0xff, 0), (w.PROD + 1, 0x6f, 0)] if nxt == 0
                               else [(w.PROD, 0xfe, 0xff)])
                    changes += [(w.COUNT + i, 0xff, 0) for i in range(4)]
                    if stats:
                        changes += [(stat_addr + i, 0xff, 0) for i in range(4)]
                    if slot == "penultimate":
                        changes += [(target, 0xfe, 0xff)]
                    expected = w.predict(case)
                    self.assertEqual(expected.events, tuple(map(tuple, trace)))
                    self.assertEqual(expected.after, after)  # includes consumer, guards and every other slot
                    self.assertEqual(expected.changes, tuple(changes))
                    self.assertEqual(w.audit(case, raw_a0=0xa5c36fff, before=before,
                                             after=after, events=trace), tuple(changes))

    def test_last_can_change_both_bytes_without_touching_suffix_guard(self):
        case = prepare_last(self.boot, raw_a0=0xa5c3002a)
        effect = w.predict(case)
        end = w.GUARD + 0xe000
        old = case.before.table
        self.assertEqual(effect.after.table, old[:end - 2] + b'\x2a\x00' + old[end:])
        self.assertEqual(effect.after.read(w.PROD, 2), 0)

    def test_smaller_explicit_limit_in_same_initialized_extent(self):
        boot = w.synthetic_boot(limit=17, table_base=w.TABLE + 0x10000)
        projected = w.Snapshot.from_regions({w.RAM: boot.ram, boot.table_base: boot.table},
                                            table_base=boot.table_base)
        case = w.prepare_fresh_cpu(projected, limit=17, consumer=13, available=2,
                                   raw_a0=0xbeef0003, stats=True, total=0x102ff, stat=9)
        effect = w.predict(case)
        self.assertEqual(effect.events[1], ("r", w.LIMIT, 4, 17))
        self.assertEqual(effect.events[5], ("w", boot.table_at + 2 * 16, 2, 3))
        self.assertEqual(effect.after.read(w.PROD, 2), 0)
        self.assertEqual(effect.after.read(w.COUNT, 4), 0x10300)
        self.assertEqual(effect.after.read(w.STATS + 0x4c, 4), 10)
        self.assertEqual(effect.after.table[w.GUARD + 2 * 17:], boot.table[w.GUARD + 2 * 17:])
        with self.assertRaisesRegex(ValueError, 'full limit word'):
            w.edge_cases(projected)

    def test_reject_inconsistent_boot_or_ownership(self):
        boot = self.boot
        with self.assertRaises(ValueError):
            replace(boot, table=boot.table[:w.GUARD + 2 * 0x4000 + w.GUARD])
        wrong_binding = ram_with(boot, (w.TAB, '<I', boot.read(w.GP + 0x7e0, 4)))
        with self.assertRaisesRegex(ValueError, 'gp[+]0x7dc'):
            prepare_last(wrong_binding)
        off = w.GUARD + 0xe000 - 2
        wrong_fill = replace(boot, table=boot.table[:off] + b'\x00\x00' + boot.table[off + 2:])
        with self.assertRaisesRegex(ValueError, 'index fill'):
            prepare_last(wrong_fill)
        with self.assertRaisesRegex(ValueError, 'both regular cursors zero'):
            prepare_last(ram_with(boot, (w.CONS, '<H', 1)))
        with self.assertRaisesRegex(ValueError, 'full limit word'):
            prepare_last(ram_with(boot, (w.LIMIT, '<I', 0x00017000)))
        for raw in (0xa5c36ffe, 0xa5c37000):  # resident extra word; out of domain
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, 'CPU-held'):
                prepare_last(boot, raw_a0=raw)
        with self.assertRaisesRegex(ValueError, 'available'):
            prepare_last(boot, available=0x6fff)


class AuditRejectionTests(unittest.TestCase):
    def setUp(self):
        self.case = prepare_last(w.synthetic_boot(limit=0x7000))
        self.effect = w.predict(self.case)

    def audit(self, **overrides):
        args = dict(raw_a0=self.case.raw_a0, before=self.case.before,
                    after=self.effect.after, events=self.effect.events)
        args.update(overrides)
        return w.audit(self.case, **args)

    def test_same_bytes_do_not_excuse_missing_or_mistyped_access(self):
        events = self.effect.events
        self.assertEqual(self.effect.after.table, self.case.before.table)  # idempotent SH
        with self.assertRaisesRegex(w.AuditError, 'exactly 8'):
            self.audit(events=events[:5] + events[6:])
        with self.assertRaisesRegex(w.AuditError, 'exactly 8'):
            self.audit(events=events + (("r", w.CONS, 2, 0x6ffb),))
        table = events[5][1]
        for bad in (("w", table, 4, 0x6fff), ("w", table, 2, 0xa5c36fff),
                    ("w", table - 2, 2, 0x6fff)):
            with self.subTest(bad=bad), self.assertRaisesRegex(w.AuditError, 'access 5'):
                self.audit(events=events[:5] + (bad,) + events[6:])
        with self.assertRaisesRegex(w.AuditError, 'access 1'):
            self.audit(events=events[:1] + (("r", w.LIMIT, 2, 0x7000),) + events[2:])
        with self.assertRaisesRegex(w.AuditError, 'access 0'):
            self.audit(events=(events[1], events[0]) + events[2:])
        with self.assertRaisesRegex(w.AuditError, 'public a0'):
            self.audit(raw_a0=0x6fff)

    def test_trace_does_not_excuse_collateral_snapshot_bytes(self):
        after = self.effect.after
        for off in (w.GUARD - 1, w.GUARD + 0xe000, w.GUARD + 2 * 8):
            buf = bytearray(after.table)
            buf[off] ^= 1
            with self.subTest(offset=off), self.assertRaisesRegex(w.AuditError, 'snapshot byte delta'):
                self.audit(after=replace(after, table=bytes(buf)))
        for addr, fmt, value in ((w.CONS, '<H', 0), (w.PROD + 2, '<H', 0),
                                 (w.STATS + 0x4c, '<I', 0), (w.COUNT, '<I', 0xffffffff)):
            with self.subTest(addr=addr), self.assertRaisesRegex(w.AuditError, 'snapshot byte delta'):
                self.audit(after=ram_with(after, (addr, fmt, value)))
        with self.assertRaisesRegex(w.AuditError, 'before snapshot'):
            self.audit(before=ram_with(self.case.before, (w.COUNT, '<I', 0)))


if __name__ == '__main__':
    unittest.main()
