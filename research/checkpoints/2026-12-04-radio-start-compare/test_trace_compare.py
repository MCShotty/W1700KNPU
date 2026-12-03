import unittest
from copy import deepcopy

from trace_compare import compare

ROW = (0, False, 0, '0123456789abcdef' * 4)
OTHER = (0xffffffff, True, 8192, 'b' * 64)
FIELDS = ('command', 'wait', 'byte_count', 'payload_sha256')


class CompareTests(unittest.TestCase):
    def check(self, left, right, prefix, field=None):
        expected = {
            'equal': field is None,
            'left_count': len(left),
            'right_count': len(right),
            'matched_prefix': prefix,
            'first_difference': None if field is None else {'index': prefix, 'field': field},
        }
        result = compare(left, right)
        self.assertEqual(result, expected)
        self.assertIs(result['equal'], expected['equal'])

    def test_duplicates_internal_fields_and_tail_drift(self):
        left = [ROW] * 850
        right = [list(ROW) for _ in left]
        self.check(left, right, 850)
        for i, field in enumerate(FIELDS):
            with self.subTest(field=field):
                right[804] = ROW[:i] + OTHER[i:]
                self.check(left, right, 804, field)
        right[804] = list(ROW)
        right[-1][3] = OTHER[3]
        self.check(left, right, 849, 'payload_sha256')
        self.check(left, right[:-1], 849, 'missing_right')
        self.check(right[:-1], left, 849, 'missing_left')

    def test_invalid_last_row_after_immediate_mismatch(self):
        bad = [OTHER, ROW, ROW[:3] + ('bad',)]
        for good in ([ROW, ROW], [ROW, ROW, ROW]):
            self.assertRaises(ValueError, compare, bad, good)
            self.assertRaises(ValueError, compare, good, bad)

    def test_shapes_and_caps(self):
        full = [ROW] * 8192
        self.check(full, full, 8192)
        for bad in (None, [], (ROW,), [None], [ROW[:3]], [ROW + (0,)], full + [ROW]):
            self.assertRaises(ValueError, compare, bad, [ROW])
            self.assertRaises(ValueError, compare, [ROW], bad)

    def test_exact_types_and_ranges(self):
        class IntSubclass(int):
            pass

        invalid = (
            (True, 0.0, IntSubclass(0), -1, 1 << 32),
            (0, 1, None),
            (False, 0.0, IntSubclass(0), -1, 8193),
            (b'a' * 64, 'a' * 63, 'A' * 64, '\uff11' * 64, 'a' * 64 + '\n'),
        )
        for i, values in enumerate(invalid):
            for value in values:
                with self.subTest(field=FIELDS[i], value=value):
                    row = ROW[:i] + (value,) + ROW[i + 1:]
                    self.assertRaises(ValueError, compare, [ROW], [row])

    def test_no_mutation(self):
        shared = list(ROW)
        left, right = [list(OTHER), shared, shared], [shared, list(OTHER)]
        before = deepcopy((left, right))
        original_rows = left + right
        self.check(left, right, 0, 'command')
        self.assertEqual((left, right), before)
        for actual, original in zip(left + right, original_rows):
            self.assertIs(actual, original)
