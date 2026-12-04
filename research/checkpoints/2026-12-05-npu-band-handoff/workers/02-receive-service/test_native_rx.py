import json
from pathlib import Path
import struct
import tempfile
import unittest

from native_fixture import PORT, RXREG, SCENES, fixture, oracle
from native_image import CALLER, VMA, Failure, caller_bytes, load_parent, transfer
from native_rx import RX, event_delta, run_suite, state_delta


class HarnessTests(unittest.TestCase):
    def test_pins_whole_input_before_use(self):
        with tempfile.TemporaryDirectory() as tmp:
            wrong = Path(tmp) / "wrong.bin"
            wrong.write_bytes(b"not the full W22 CODE")
            with self.assertRaisesRegex(Failure, "whole-file SHA-256 mismatch"):
                load_parent(wrong)

    def test_transfer_decoder_for_both_real_caller_targets(self):
        for entry in (RX, VMA):
            upper, call, marker = struct.unpack("<III", caller_bytes(entry))
            self.assertEqual(upper & 0xfff, (5 << 7) | 0x37)
            self.assertEqual(marker, 0x00100073)
            regs = {5: upper & 0xfffff000}
            x = transfer(CALLER + 4, call, 4, regs.__getitem__)
            self.assertEqual((x.target, x.rd, x.fallthrough), (entry, 1, CALLER + 8))

    def test_rv32_link_and_return_forms(self):
        regs = {1: 0x2340, 5: 0x3451}
        for word, size, target, rd, ret in (
            (0xffdff0ef, 4, 0xffc, 1, False),  # jal ra,-4
            (0x2011, 2, 0x1004, 1, False),     # c.jal +4
            (0x9282, 2, 0x3450, 1, False),     # c.jalr t0 (mask bit zero)
            (0x00008067, 4, 0x2340, 0, True),  # jalr x0,0(ra)
            (0x8082, 2, 0x2340, 0, True),      # c.jr ra
        ):
            with self.subTest(word=hex(word)):
                x = transfer(0x1000, word, size, regs.__getitem__)
                self.assertEqual((x.target, x.rd, x.fallthrough, x.ret), (target, rd, 0x1000 + size, ret))

    def test_comparison_is_ordered_including_reads_and_actual_return(self):
        reads = [("r", 1000, 4, 1), ("r", 2000, 2, 2)]
        tail = [("w", "band_out", 1, 1), ("outer-return", 1)]
        left = [(e, RX + i * 4) for i, e in enumerate(reads + tail)]
        same = [(e, VMA + i * 2) for i, e in enumerate(reads + tail)]
        self.assertIsNone(event_delta(left, same))
        diff = event_delta(left, [same[1], same[0], *same[2:]])
        self.assertEqual(diff["index"], 0)
        self.assertEqual(diff["left"][0]["event"], reads[0])
        self.assertEqual(diff["right"][0]["event"], reads[1])
        self.assertEqual(event_delta(left, same[:-1])["index"], 3)
        changed_band = list(same)
        changed_band[2] = (("w", "band_out", 1, 0), VMA + 4)
        self.assertEqual(event_delta(left, changed_band)["index"], 2)

    def test_external_snapshot_includes_unselected_storage(self):
        original = fixture(SCENES["one-r0"])
        modified = dict(original)
        modified["txwi1"] = b"\x04" + original["txwi1"][1:]
        self.assertEqual(set(state_delta(original, modified)), {"txwi1"})

    def test_oracle_distinguishes_no_input_empty_and_eighth_refusal(self):
        def events(name):
            s = SCENES[name]
            return oracle(s, fixture(s))[0]

        idle = events("no-input-r1")
        self.assertEqual(idle[-1], ("outer-return", 0))
        self.assertNotIn(("call", "pop"), idle)
        empty = events("empty-r1-wrap")
        self.assertIn(("return", "pop", 0xffffffff), empty)
        self.assertIn(("w", RXREG + 16, 4, 1023), empty)
        self.assertFalse(any(e[:2] == ("call", "publish") for e in empty))
        self.assertEqual(empty[-1], ("outer-return", 1))
        eighth = events("empty-on-eighth")
        self.assertEqual([e for e in eighth if e[:2] == ("call", "publish")], [("call", "publish", 0, 7)])
        self.assertIn(("w", PORT[0] + 8, 4, 4), eighth)
        for ring, band, count in ((0, 1, 3), (1, 1, 1)):
            tail = events(f"eight-plus-partial-r{ring}")
            self.assertEqual([e[2:] for e in tail if e[:2] == ("call", "publish")], [(band, 8), (band, count)])


class NativeTests(unittest.TestCase):
    def test_required_compiled_differential(self):
        # Missing W23_PARENT or tools is a test error, not a skip or hosted fallback.
        report = run_suite()
        self.assertEqual(set(report["cases"]), set(SCENES))
        self.assertEqual(report["build"]["vma"], "0x85280000")
        self.assertEqual(report["modeled_callees"], [])
        for name, row in report["cases"].items():
            with self.subTest(schedule=name):
                self.assertTrue(row["passed"], json.dumps(row, sort_keys=True, indent=2))
                for side, entry in (("reference", RX), ("proposal", VMA)):
                    outer, = [call for call in row[side]["calls"] if call["helper"] == "outer"]
                    self.assertEqual((outer["callee"], outer["ra"], outer["count"]),
                                     (hex(entry), hex(CALLER + 8), 1))


if __name__ == "__main__":
    unittest.main()
