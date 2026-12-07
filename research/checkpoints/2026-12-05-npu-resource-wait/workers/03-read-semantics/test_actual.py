"""Run the real mounted-artifact check; decoder controls are inert bytes only."""

import json
import os
import struct
import unittest
from unittest.mock import patch

import actual


class ActualTests(unittest.TestCase):
    def test_actual(self):
        report = actual.check()
        self.assertEqual(json.loads(json.dumps(report, allow_nan=False)), report)

        elf = report["elf"]
        self.assertEqual(elf["leaf_section"], ".rw_text")
        self.assertEqual(elf["symbol_bytes"], {
            "w31_first": 4,
            "w31_retry": 4,
            "w31_wait_route": 44,
            "w31_read_resident": 10,
        })
        self.assertEqual(elf["instructions"][1:], ["lw", "c.jr ra"])
        self.assertEqual(elf["memory_operations"], 1)
        self.assertEqual(elf["loads"], 1)
        self.assertEqual(elf["load_width_bytes"], 4)
        self.assertEqual(elf["stores"], 0)
        self.assertEqual(elf["secondary_dereferences"], 0)

        native = report["native"]
        self.assertTrue(native["distinct_loaded_images"])
        self.assertEqual(set(native["symbol_bytes"]), {"proposal", "firmware"})
        for role, symbols in native["symbol_bytes"].items():
            with self.subTest(role=role):
                self.assertEqual(set(symbols), {"w31_read_resident", "w31_resident_declaration"})
                self.assertGreater(symbols["w31_read_resident"], 0)
                self.assertEqual(symbols["w31_resident_declaration"], 4)
        self.assertGreaterEqual(native["token_transitions_per_library"], 6)
        self.assertGreaterEqual(native["reads_per_state"], 2)
        self.assertEqual(native["calls_per_library"],
                         (1 + native["token_transitions_per_library"]) * native["reads_per_state"])
        self.assertTrue(native["exact_uint32_returns"])
        # These are snapshot assertions, not an instruction-level store check.
        self.assertTrue(native["declaration_snapshots_unchanged"])
        self.assertIn("cannot exclude same-value stores", native["snapshot_limit"])

    def test_missing_inputs_fail_closed(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(AssertionError, "missing required input W31_HERE"):
                actual.check()

    def test_rv32_decoder_rejects_inert_controls(self):
        # Immediates/PCs here are decoder metadata, not native data or pointers.
        pc = 0x1000
        upper, load, ret = 0x123457B7, 0xFFC7A503, 0x8082  # lui a5; lw a0,-4(a5); c.jr ra
        good = struct.pack("<IIH", upper, load, ret)
        self.assertEqual(actual._decode_leaf(good, pc), ("lui", 0x12344FFC))
        relative = struct.pack("<IIH", (upper & ~0x7F) | 0x17, load, ret)
        self.assertEqual(actual._decode_leaf(relative, pc), ("auipc", 0x12345FFC))
        for label, bad in (
            ("same-value store", struct.pack("<IIIH", upper, load, 0xFEA7AE23, ret)),
            ("duplicate load", struct.pack("<IIIH", upper, load, load, ret)),
            ("load through return word", struct.pack("<IIIH", upper, load, 0x00052503, ret)),
            ("store instead of load", struct.pack("<IIH", upper, 0xFEA7AE23, ret)),
            ("not a word load", struct.pack("<IIH", upper, load ^ 0x1000, ret)),
            ("load through an unset base", struct.pack("<IIH", upper, 0xFFC52503, ret)),
            ("jump through return word", struct.pack("<IIH", upper, load, 0x8502)),
        ):
            with self.subTest(label=label), self.assertRaises(AssertionError):
                actual._decode_leaf(bad, pc)


if __name__ == "__main__":
    unittest.main()
