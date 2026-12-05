"""Live offline integration and metadata-only refusal checks. No fixtures or skips."""

import hashlib
import json
import unittest

import actual


def _encoded(value):
    return json.dumps(value, sort_keys=True).encode("utf-8")


def _reseal_pair(pair, linked):
    raw = _encoded(pair)
    linked["pair"] = hashlib.sha256(raw).hexdigest()
    return raw, _encoded(linked)


class TestActual(unittest.TestCase):
    def test_check(self):
        report = actual.check()
        self.assertIsInstance(report, dict)
        self.assertTrue(report)
        json.dumps(report, allow_nan=False)

        hosted = report["hosted"]
        self.assertEqual(hosted["boolean_values"], [0, 1])
        self.assertIs(hosted["isolated_storage"], True)
        self.assertEqual(hosted["band_line"], 0x232B)

        linked = report["linked"]
        self.assertIs(linked["same_fixed_byte"], True)
        for kind, mnemonic, effect in (("read", "lbu", "zero-extend byte into a0"),
                                       ("store", "sb", "store low byte of a0")):
            with self.subTest(kind=kind):
                leaf = linked[kind]
                self.assertEqual((leaf["mnemonic"], leaf["effect"], leaf["width_bytes"],
                                  leaf["instruction_bytes"], leaf["offset_in_leaf"]),
                                 (mnemonic, effect, 1, 4, 4))
        self.assertEqual(linked["extents"]["w30_band0"], {"elf_bytes": 26, "analyzed_bytes": 6})
        self.assertEqual(linked["extents"]["w30_force"], {"elf_bytes": 100, "analyzed_bytes": 10})
        self.assertEqual(report["nominal_runtime_accesses"]["status"], "unavailable")

    def test_linked_pins_raw_pair_bytes(self):
        pair_raw, linked_raw, elf_raw = actual._inputs()
        with self.assertRaisesRegex(actual.VerificationError, "does not pin the supplied PAIR"):
            actual._verify_linked(pair_raw + b"\n", linked_raw, elf_raw)

    def test_agreeing_reports_cannot_move_elf_leaf(self):
        pair_raw, linked_raw, elf_raw = actual._inputs()
        for name in ("w30_flag_read", "w30_flag_store"):
            with self.subTest(symbol=name):
                pair, linked = json.loads(pair_raw), json.loads(linked_raw)
                pair["build"]["symbols"][name]["pc"] += 2
                linked["symbols"][name]["pc"] += 2
                changed_pair, changed_linked = _reseal_pair(pair, linked)
                with self.assertRaisesRegex(actual.VerificationError, "extent does not match ELF"):
                    actual._verify_linked(changed_pair, changed_linked, elf_raw)

    def test_resealed_text_digest_must_match_elf(self):
        pair_raw, linked_raw, elf_raw = actual._inputs()
        pair, linked = json.loads(pair_raw), json.loads(linked_raw)
        pair["build"]["sections"][".sc_text"]["sha256"] = "0" * 64
        changed_pair, changed_linked = _reseal_pair(pair, linked)
        with self.assertRaisesRegex(actual.VerificationError, r"\.sc_text: section hash"):
            actual._verify_linked(changed_pair, changed_linked, elf_raw)

    def test_reported_analysis_is_not_full_force_allocation(self):
        pair_raw, linked_raw, elf_raw = actual._inputs()
        linked = json.loads(linked_raw)
        row = linked["symbols"]["w30_force"]
        row["analyzed_bytes"] = row["elf_bytes"]
        with self.assertRaisesRegex(actual.VerificationError, "wrong analyzed extent"):
            actual._verify_linked(pair_raw, _encoded(linked), elf_raw)


if __name__ == "__main__":
    unittest.main()
