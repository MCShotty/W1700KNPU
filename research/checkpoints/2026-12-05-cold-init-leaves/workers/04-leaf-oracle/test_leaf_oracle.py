"""Synthetic outer traces and targeted alterations; no device or CPU runner."""

import json
import unittest

from leaf_oracle import check


CLEAR_RESULT = 0xF00D1234
TABLE_RESULT = 0xE1234567
AUX_BASE = 0xC1234000


def _l2_trace():
    return [
        ["call", 0x840048F4, [0x8401C744, 0x8401BF3C]],
        ["w", 0x1EC0F200, 4, 1],
        ["call", 0x840103AA, [0x3E880000, 0, 0x40000]],
    ]


def _tables_trace():
    trace = [
        ["w", 0x3E90396B, 1, 0],
        ["w", 0x3E901FD8, 1, 0],
        ["w", 0x3E9045E4, 1, 0],
        ["w", 0x3E9021F0, 2, 3],
        ["w", 0x3E90396B, 1, 1],
    ]
    # Each range ends at the first address outside its array.
    for a, b, c, d, e, f, g, h in zip(
        range(0x3E90461C, 0x3E90462C),
        range(0x3E9045E8, 0x3E9045F8),
        range(0x3E9029F8, 0x3E902A78, 8),
        range(0x3E901F50, 0x3E901FD0, 8),
        range(0x3E9045A4, 0x3E9045E4, 4),
        range(0x3E903910, 0x3E903950, 4),
        range(0x3E902CD0, 0x3E902CE0),
        range(0x3E9045FC, 0x3E90460C),
    ):
        trace.extend([
            ["w", a, 1, 0], ["w", b, 1, 0],
            ["w", c, 4, 0], ["w", c + 4, 4, 0],
            ["w", d, 4, 0], ["w", d + 4, 4, 0],
            ["w", e, 4, 0], ["w", f, 4, 0],
            ["w", g, 1, 255], ["w", h, 1, 255],
        ])
    trace.extend([
        ["call", 0x8400B928, []],
        ["call", 0x8400A364, [2]],
        ["w", 0x3E904588, 4, 0],
        ["w", 0x3E9021E0, 4, 0x1A],
        ["w", 0x3E9021E4, 4, 0],
        ["w", 0x3E902A84, 4, 0],
        ["call", 0x8400BAAE, []],
        ["call", 0x84005200, [0x109]],
        ["w", 0x3E902AC0, 4, TABLE_RESULT],
    ])
    return trace


def _aux_trace():
    trace = [
        ["call", 0x84005200, [0x181]],
        ["w", 0x1FB50800, 4, 0x01234000],
        ["w", 0x1FB50804, 4, 2048],
        ["w", 0x3E901F34, 4, 0x7F4087FF],
        ["w", 0x3E901F1C, 4, AUX_BASE],
    ]
    for i, entry in enumerate(range(AUX_BASE, 0xC1244000, 32)):
        byte = (17 + 29 * i) % 256
        trace.extend([
            ["r", entry + 7, 1, byte],
            ["w", entry + 20, 4, 0x7F4087FF],
            ["w", entry + 7, 1, 128 + byte % 64],
        ])
    trace.extend([
        ["w", 0x1FB50808, 4, 0],
        ["w", 0x3E9046C8, 4, 0x7FF],
        ["w", 0x1FB50A2C, 4, 0x01010101],
        ["w", 0x1FB50A28, 4, 1],
        ["r", 0x1FB50A04, 4, 0x11223384],
        ["w", 0x1FB50A04, 4, 0x11223385],
        ["r", 0x1FB50A04, 4, 0x55667702],
        ["w", 0x1FB50A04, 4, 0x55667742],
        ["r", 0x1FB50A04, 4, 0x89ABCDC0],
        ["w", 0x1FB50A04, 4, 0x89ABCDF0],
        ["call", 0x84003254, [0x5F, 0x84008F6E, 1]],
        ["w", 0x1FB52230, 4, 3],
        ["w", 0x1FB521F0, 4, 0x80048004],
        ["r", 0x1FB50FE8, 4, 0xA5EFE5C3],
        ["w", 0x1FB50FE8, 4, 0xA5FB01C3],
    ])
    return trace


def _alter(trace, index, field, value):
    changed = trace[:]
    changed[index] = trace[index][:]
    changed[index][field] = value
    return changed


def _swap(trace, first, second):
    changed = trace[:]
    changed[first], changed[second] = changed[second], changed[first]
    return changed


class LeafOracleTests(unittest.TestCase):
    def test_l2_reports_counts_and_checks_tail_return(self):
        trace = json.loads(json.dumps(_l2_trace()))
        self.assertEqual(check("l2", trace, CLEAR_RESULT, clear_return=CLEAR_RESULT),
                         {"events": 3, "reads": 0, "writes": 1, "calls": 2})
        with self.assertRaises(ValueError):
            check("l2", trace, 0x3E880000, clear_return=CLEAR_RESULT)

    def test_l2_rejects_bad_helpers_and_non_outer_events(self):
        trace = _l2_trace()
        for label, bad in {
            "diagnostic target": _alter(trace, 0, 1, 0x840048F6),
            "diagnostic pointer order": _alter(trace, 0, 2, [0x8401BF3C, 0x8401C744]),
            "clear byte count": _alter(trace, 2, 2, [0x3E880000, 0, 0x3FFFF]),
            "missing tail call": trace[:-1],
            "extra effect of helper body": trace + [["w", 0x3E880000, 4, 0]],
        }.items():
            with self.subTest(label=label), self.assertRaises(ValueError):
                check("l2", bad, 0)

    def test_wrong_shapes_and_non_integer_fields_are_errors(self):
        trace = _l2_trace()
        for bad in (None, [trace[0], ["w", 0x1EC0F200, 4], trace[2]],
                    _alter(trace, 0, 2, None), _alter(trace, 1, 2, 4.0),
                    _alter(trace, 1, 3, True)):
            with self.subTest(events=bad), self.assertRaises(ValueError):
                check("l2", bad, 0)
        with self.assertRaises(ValueError):
            check("l2", trace, False)
        with self.assertRaises(ValueError):
            check("unknown", trace, 0)

    def test_tables_checks_counts_lookup_write_and_return(self):
        trace = _tables_trace()
        self.assertEqual(check("tables", trace, TABLE_RESULT, lookup=TABLE_RESULT),
                         {"events": 174, "reads": 0, "writes": 170, "calls": 4})
        with self.assertRaises(ValueError):
            check("tables", trace, 0, lookup=TABLE_RESULT)
        bad = _alter(trace, 173, 3, TABLE_RESULT ^ 1)
        with self.assertRaises(ValueError):
            check("tables", bad, TABLE_RESULT, lookup=TABLE_RESULT)

    def test_tables_rejects_a_changed_store_in_each_entry(self):
        trace = _tables_trace()
        for entry in range(16):
            index = 5 + 10 * entry + entry % 10
            bad = _alter(trace, index, 3, trace[index][3] ^ 1)
            with self.subTest(entry=entry), self.assertRaises(ValueError):
                check("tables", bad, TABLE_RESULT, lookup=TABLE_RESULT)

    def test_tables_rejects_bad_order_width_and_guard_write(self):
        trace = _tables_trace()
        for label, bad in {
            "halfword store widened": _alter(trace, 3, 2, 4),
            "two word stores reversed in final entry": _swap(trace, 157, 158),
            "tail store before mode call": _swap(trace, 166, 167),
            "scratch argument is not in the schema": _alter(trace, 165, 2, [0]),
            "wrong lookup selector": _alter(trace, 172, 2, [0x181]),
            "store to first guard byte": trace[:165] + [["w", 0x3E90462C, 1, 0]] + trace[165:],
        }.items():
            with self.subTest(label=label), self.assertRaises(ValueError):
                check("tables", bad, TABLE_RESULT, lookup=TABLE_RESULT)

    def test_aux_reports_counts_and_returns_zero(self):
        trace = _aux_trace()
        self.assertEqual(check("aux", trace, 0, lookup=AUX_BASE),
                         {"events": 6164, "reads": 2052, "writes": 4110, "calls": 2})
        with self.assertRaises(ValueError):
            check("aux", trace, AUX_BASE, lookup=AUX_BASE)

    def test_aux_byte_write_depends_on_that_slots_read(self):
        trace = _aux_trace()
        for slot in (0, 17, 1024, 2047):
            index = 5 + 3 * slot
            changed = _alter(trace, index, 3, trace[index][3] ^ 0x41)
            with self.subTest(slot=slot):
                with self.assertRaises(ValueError):
                    check("aux", changed, 0, lookup=AUX_BASE)
                fixed = _alter(changed, index + 2, 3, trace[index + 2][3] ^ 1)
                self.assertEqual(check("aux", fixed, 0, lookup=AUX_BASE)["events"], 6164)

    def test_aux_rejects_bad_descriptor_order_width_and_bounds(self):
        trace = _aux_trace()
        for label, bad in {
            "wrong register base": _alter(trace, 1, 3, AUX_BASE),
            "using truncated base in the ring": _alter(trace, 5, 1, 0x01234007),
            "store before lbu": _swap(trace, 5, 6),
            "word read in place of byte read": _alter(trace, 5, 2, 4),
            "byte outside its range": _alter(trace, 5, 3, 0x111),
            "wrong last descriptor word": _alter(trace, 6147, 3, 0x7F4087FE),
            "missing last descriptor byte store": trace[:6148] + trace[6149:],
            "write to guard after ring": trace[:6149] + [["w", 0xC1244014, 4, 0]] + trace[6149:],
        }.items():
            with self.subTest(label=label), self.assertRaises(ValueError):
                check("aux", bad, 0, lookup=AUX_BASE)

    def test_aux_each_mmio_read_independently_controls_its_write(self):
        trace = _aux_trace()
        for index in (6153, 6155, 6157, 6162):
            # Bit 31 survives each of the four transformations.
            changed = _alter(trace, index, 3, trace[index][3] ^ 0x80000000)
            with self.subTest(read=index):
                with self.assertRaises(ValueError):
                    check("aux", changed, 0, lookup=AUX_BASE)
                fixed = _alter(changed, index + 1, 3, trace[index + 1][3] ^ 0x80000000)
                self.assertEqual(check("aux", fixed, 0, lookup=AUX_BASE)["reads"], 2052)

    def test_aux_checks_protocol_on_both_sides_of_registration(self):
        trace = _aux_trace()
        collapsed = trace[:6154] + [["w", 0x1FB50A04, 4, 0x112233F5]] + trace[6159:]
        for label, bad in {
            "three RMWs collapsed into one": collapsed,
            "callback registered too early": _swap(trace, 6158, 6159),
            "callback registered too late": _swap(trace, 6159, 6160),
            "wrong handler address": _alter(trace, 6159, 2, [0x5F, 0x84008F70, 1]),
            "post-callback write without fresh read": trace[:6162] + trace[6163:],
            "post-callback bits not cleared": _alter(trace, 6163, 3, 0xA5FF01C3),
        }.items():
            with self.subTest(label=label), self.assertRaises(ValueError):
                check("aux", bad, 0, lookup=AUX_BASE)


if __name__ == "__main__":
    unittest.main()
