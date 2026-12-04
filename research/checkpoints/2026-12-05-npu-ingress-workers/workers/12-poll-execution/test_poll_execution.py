"""Pure unit tests, plus host_suite(raw) for integration on supplied selected CODE."""
from collections import Counter
from dataclasses import replace
import unittest
from unittest.mock import patch

import poll_execution as pe


class ReferenceTests(unittest.TestCase):
    def test_exact_scope(self):
        self.assertEqual(pe.CODE_SHA256,
                         "9abef96dc13eb115d31989f3c363b54bae2d818941f16eb4724f204c7338e47b")
        self.assertEqual(pe.CODE_CEILING, 0x84009fc8)
        self.assertEqual(pe.WINDOWS, {"990e": (0x8400990e, 0x8400994a),
                                      "9960": (0x84009960, 0x840099b4)})
        for loop, (lo, hi) in pe.WINDOWS.items():
            with self.subTest(loop=loop):
                pcs = pe._STARTS[loop]
                self.assertEqual((pcs[0], pcs[-1] + 2), (lo, hi))
                self.assertLessEqual(hi, pe.CODE_CEILING)
                self.assertTrue(set(pe._LOADS[loop]) | set(pe._EXITS[loop]) <= set(pcs))
        self.assertEqual(set(pe._EXITS['990e'].values()), {0x84003712, pe.CALLER})
        self.assertEqual(set(pe._EXITS['9960'].values()), {0x84003712, 0x84004e1c})

    def test_990e_full_word_and_order(self):
        r = pe._oracle(pe._case("990e", (0x55, 0x80000055), (0x80000055,) * 2))
        self.assertEqual(r, pe._Result("returned", pe.CALLER, (
            ("read", 0x8400991e, 0x1fb5080c, 4, 0x55),
            ("read", 0x84009922, 0x3e9046c0, 4, 0x80000055),
            ("wait", 0x84009932, 0x84003712, 10, 0x84009936, True),
            ("read", 0x84009936, 0x1fb5080c, 4, 0x80000055),
            ("read", 0x8400993a, 0x3e9046c0, 4, 0x80000055),
            ("return", 0x84009948, pe.CALLER),
        )))

    def test_990e_peer_exhaustion_does_not_retire_a_load(self):
        r = pe._oracle(pe._case("990e", (3, 4), (2,)))
        self.assertEqual((r.outcome, r.stop_pc, r.pending),
                         ("incomplete", 0x8400993a, ("read", 0x3e9046c0, 4)))
        self.assertEqual([e[0] for e in r.trace], ["read", "read", "wait", "read"])
        self.assertEqual(r.trace[-1], ("read", 0x84009936, 0x1fb5080c, 4, 4))

    def test_9960_upper_bits_do_not_keep_it_busy(self):
        r = pe._oracle(pe._case("9960", (0xffff0000, 0x80000000, 1)))
        self.assertEqual(r, pe._Result("tail_boundary", 0x84004e1c, (
            ("wait", 0x8400996e, 0x84003712, 100, 0x84009972, True),
            ("read", 0x84009976, 0x1fb50fe4, 4, 0xffff0000),
            ("wait", 0x84009984, 0x84003712, 100, 0x84009988, True),
            ("read", 0x84009976, 0x1fb50fe4, 4, 0x80000000),
            ("wait", 0x84009984, 0x84003712, 100, 0x84009988, True),
            ("tail", 0x84009992, 0x84004e1c, pe.CALLER),
        )))

    def test_9960_inner_wait_and_recheck(self):
        r = pe._oracle(pe._case("9960", (0x8000, 2, 0x56780000, 0)))
        self.assertEqual(r.outcome, "tail_boundary")
        self.assertEqual([e[1] for e in r.trace if e[0] == "read"],
                         [0x84009976, 0x8400999e, 0x8400999e, 0x84009976])
        self.assertEqual([e[1] for e in r.trace if e[0] == "wait"],
                         [0x8400996e, 0x8400999a, 0x8400999a, 0x840099ac, 0x84009984])

    def test_incomplete_still_waiting_and_blocked_delay(self):
        cases = pe._cases()
        for name, pc, address, nreads, nwaits in (
                ("990e_still_unequal", 0x84009936, 0x1fb5080c, 12, 6),
                ("9960_still_busy", 0x8400999e, 0x1fb50fe4, 6, 7),
                ("9960_pending_after_quiet", 0x84009976, 0x1fb50fe4, 1, 2),
                ("9960_pending_after_inner_clear", 0x84009976, 0x1fb50fe4, 2, 3)):
            with self.subTest(name=name):
                r = pe._oracle(cases[name])
                self.assertEqual((r.outcome, r.stop_pc, r.pending),
                                 ("incomplete", pc, ("read", address, 4)))
                self.assertEqual(Counter(e[0] for e in r.trace), {"read": nreads, "wait": nwaits})
        for name, link in (("990e_pending_wait", 0x84009936), ("9960_pending_final_wait", 0x84009988)):
            with self.subTest(name=name):
                r = pe._oracle(cases[name])
                self.assertEqual((r.outcome, r.stop_pc, r.pending),
                                 ("incomplete", 0x84003712, ("wait_return", 0x84003712, link)))
                self.assertIs(r.trace[-1][-1], False)
                self.assertFalse(any(e[0] in ("return", "tail") for e in r.trace))

    def test_comparison_fails_on_width_or_outcome_mismatch(self):
        case = pe._case("990e", (5,), (5,))
        expected = pe._oracle(case)
        kind, pc, address, width, word = expected.trace[0]
        wrong_width = ((kind, pc, address, width // 2, word), *expected.trace[1:])
        for changed in (replace(expected, trace=wrong_width), replace(expected, outcome="incomplete")):
            with self.subTest(changed=changed), patch.object(pe, "_native", return_value=changed):
                with self.assertRaises(pe.ProbeError):
                    pe._compare(b"", case)  # no emulator in this test


class InputTests(unittest.TestCase):
    def test_reject_before_emulator(self):
        released = memoryview(b"x")
        released.release()
        for invalid in (None, 0x10000, "code.bin", [0] * 4, b"", bytes(0x10000),
                        memoryview(bytes(0x20000))[::2],
                        memoryview(bytes(0x20000)).cast("I"), released):
            with self.subTest(kind=type(invalid)), patch.object(pe, "_native") as native:
                with self.assertRaises(pe.InputError):
                    pe.check(invalid)
                native.assert_not_called()

    def test_word_and_wait_limits(self):
        for bad in (None, b"1234", iter((0,)), (False,), (-1,), (1 << 32,), (1.0,),
                    (0,) * (pe.MAX_WORDS + 1)):
            with self.subTest(bad=bad):
                with self.assertRaises(pe.InputError):
                    pe._case("9960", bad)
                with self.assertRaises(pe.InputError):
                    pe._case("990e", (), bad)
        for bad in (-1, pe.MAX_STEPS + 1, True, 1.25, "2"):
            with self.subTest(bad=bad), self.assertRaises(pe.InputError):
                pe._case("990e", (), (), wait_returns=bad)
        self.assertEqual(pe._case("990e", (0, 0xffffffff), []).peer_words, ())


def host_suite(raw):
    """Construct unittest integration tests. The caller supplies the raw buffer."""
    class SuppliedCodeTests(unittest.TestCase):
        def setUp(self):
            self.code = pe._selected(raw)

        def test_selected_run_and_pending_outcomes(self):
            data = bytearray(self.code)
            report = pe.check(memoryview(data))
            self.assertEqual(data, self.code)
            self.assertTrue(report["matched"])
            self.assertFalse(report["physical"])
            from hashlib import sha256
            self.assertEqual(report["code_sha256"], sha256(self.code).hexdigest())
            cases = report["cases"]
            self.assertEqual(Counter(c["outcome"] for c in cases.values()),
                             {"returned": 3, "tail_boundary": 4, "incomplete": 7})
            self.assertEqual(cases['990e_equal_nonzero']['trace'], (
                ("read", 0x8400991e, 0x1fb5080c, 4, 0x89abcdef),
                ("read", 0x84009922, 0x3e9046c0, 4, 0x89abcdef),
                ("return", 0x84009948, pe.CALLER),
            ))
            self.assertEqual(cases['9960_upper_only']['trace'][-1],
                             ("tail", 0x84009992, 0x84004e1c, pe.CALLER))
            for c in cases.values():
                if c["outcome"] == "incomplete":
                    self.assertIsNotNone(c["pending"])
                    self.assertFalse(any(e[0] in ("return", "tail") for e in c["trace"]))
                elif c["loop"] == "9960":
                    self.assertEqual(c["stop_pc"], 0x84004e1c)
                    self.assertFalse(any(e[0] == "return" for e in c["trace"]))

        def test_public_probes_and_validation(self):
            r = pe.probe_990e(self.code, [0x12345678], [])
            self.assertEqual((r["outcome"], r["stop_pc"], r["trace"]),
                             ("incomplete", 0x84009922,
                              (("read", 0x8400991e, 0x1fb5080c, 4, 0x12345678),)))
            r = pe.probe_9960(self.code, [0, 0], wait_returns=0)
            self.assertEqual((r["outcome"], r["trace"]),
                             ("incomplete", (("wait", 0x8400996e, 0x84003712, 100, 0x84009972, False),)))
            with patch.object(pe, "_native") as native:
                with self.assertRaises(pe.InputError):
                    pe.probe_990e(self.code, [1 << 32], [1])
                with self.assertRaises(pe.InputError):
                    pe.probe_9960(self.code, [], wait_returns=True)
                native.assert_not_called()

        def test_mutations_inside_and_outside_windows_rejected(self):
            with patch.object(pe, "_native") as native:
                for offset in (0x9932, 0x997e, 0x994a, 0):
                    with self.subTest(offset=hex(offset)):
                        mutant = bytearray(self.code)
                        mutant[offset] ^= 1
                        with self.assertRaisesRegex(pe.InputError, "SHA-256"):
                            pe.check(mutant)
                for invalid in (self.code[:-1], self.code[0x990e:0x99b4], b"\x00" + self.code):
                    with self.assertRaises(pe.InputError):
                        pe.check(invalid)
                native.assert_not_called()

    return unittest.defaultTestLoader.loadTestsFromTestCase(SuppliedCodeTests)


if __name__ == "__main__":
    unittest.main()
