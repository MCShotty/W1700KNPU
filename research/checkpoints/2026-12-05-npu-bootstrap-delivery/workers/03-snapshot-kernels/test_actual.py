"""Mandatory local hosted comparison, plus dependency-free checker controls."""

import ctypes
import json
import unittest

import actual

_SAMPLE = bytes.fromhex("123456789abcdef0 807f01fe")


class ActualTests(unittest.TestCase):
    def test_hosted_readers(self):
        summary = actual.check()
        self.assertEqual(summary["captured"], {"parent": 6, "child": 6})
        self.assertGreaterEqual(summary["value_structures"], 256)
        json.dumps(summary)


class PureControls(unittest.TestCase):
    def test_agreement_and_value_are_both_required(self):
        for width, correct, wrong in ((1, 0x80, 0xFFFFFF80), (4, 0xFE017F80, 0x807F01FE)):
            with self.subTest(width=width):
                def good(_):
                    return correct

                def bad(_):
                    return wrong

                actual._compare(_SAMPLE, width, good, good, "control")
                with self.assertRaisesRegex(AssertionError, "proposal and firmware differ"):
                    actual._compare(_SAMPLE, width, bad, good, "control")
                with self.assertRaisesRegex(AssertionError, "unsigned value mismatch"):
                    actual._compare(_SAMPLE, width, bad, bad, "control")

    def test_any_changed_byte_fails_even_with_correct_results(self):
        def good(_):
            return 0xFE017F80

        for offset in range(len(_SAMPLE)):
            def clobber(arg):
                octets = ctypes.cast(arg, ctypes.POINTER(ctypes.c_uint8))
                octets[offset] ^= 1
                return good(arg)

            for side, pair in (("proposal", (clobber, good)), ("firmware", (good, clobber))):
                with self.subTest(offset=offset, side=side):
                    with self.assertRaisesRegex(AssertionError, f"{side}: input bytes changed"):
                        actual._compare(_SAMPLE, 4, *pair, "control")


if __name__ == "__main__":
    unittest.main()
