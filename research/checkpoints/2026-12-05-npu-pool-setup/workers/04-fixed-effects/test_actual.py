"""Real-input qualification and focused in-memory controls (no fixture captures)."""
from copy import deepcopy
from dataclasses import replace
import hashlib
import json
import unittest

import actual
from effects import EffectsError


class ActualFixedEffectsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = actual._load()
        cls.layout = actual._bind(cls.inputs)

    def test_canonical_capture_through_no_argument_check(self):
        report = actual.check()
        self.assertLess(len(json.dumps(report).encode("utf-8")), 12 * 1024)
        self.assertIs(report["physical"], False)
        self.assertEqual((report["fixed_field_stores"], report["table_stores"], report["combined_stores"],
                          report["wait_calls"]), (15, 73728, 73743, 1))
        measured = self.inputs.boot["phases"]
        writes = report["fixed_writes"]
        for side in ("parent", "child"):
            self.assertEqual([(s["phase"], s[side]["pc"], s["width"], s["value"]) for s in writes],
                             [(r["phase"], r["pc"], r["width"], r["value"]) for r in measured[side]["stores"]])
            self.assertEqual(sum(s[side]["opcode"] == "sh" for s in writes), 4)
        self.assertEqual(report["source_calls"], measured["child"]["calls"])
        for idx, ptr in ((8, "8a"), (11, "12")):
            row = writes[idx]
            self.assertEqual((row["value"], row["width"], row["child"]["opcode"], row["child"]["instruction_bytes"]),
                             (ptr, 4, "c.sw", 2))
        self.assertEqual([(s["selector"], s["link"]) for s in report["selector_links"]],
                         [(0x8A, 0x84004ECA), (0x12, 0x84004EEE), (0x1D, 0x84004F2C)])
        self.assertEqual(report["selector_links"][2]["native_publication"], 0x84004F34)
        self.assertEqual(report["wait"]["resident_reads"], [[0x84004F0A, False], [0x84004F16, True]])
        self.assertEqual(report["stage_snapshot_pairs_matched"], 10)
        self.assertEqual(report["external_use"], "not observed")
        w26 = self.inputs.w26["initializer"]["child"]["loops"]
        for name, n in (("small", 16384), ("regular", 28672), ("zero", 28672)):
            row = report["fills"][name]
            self.assertEqual((row["halfwords"], row["width"], row["contents_sha256"]), (n, 2, w26[name]["contents"]))
            self.assertRegex(row["ordered_relative_sha256"], r"^[0-9a-f]{64}$")
            if "receipt_ordered_sha256" in row:
                self.assertEqual(row["receipt_ordered_sha256"], w26[name]["ordered"])
        self.assertEqual(report["fills"]["zero"]["contents_sha256"], hashlib.sha256(bytes(2 * 28672)).hexdigest())
        self.assertEqual(len({r["ordered_relative_sha256"] for r in report["fills"].values()}), 3)

    def test_reject_parent_word_from_another_actual_store(self):
        boot = deepcopy(self.inputs.boot)
        rows = boot["phases"]["parent"]["stores"]
        rows[0]["instruction"] = rows[1]["instruction"]  # same SW width; wrong native word
        with self.assertRaisesRegex(EffectsError, r"parent secondary-pop-selector actual store\.instruction"):
            actual._fixed(self.inputs, self.layout, boot)

    def test_reject_selector_relabel_at_shared_pointer_pc(self):
        boot = deepcopy(self.inputs.boot)
        rows = boot["phases"]["child"]["stores"]
        self.assertEqual(rows[8]["pc"], rows[11]["pc"])
        rows[8]["value"], rows[11]["value"] = rows[11]["value"], rows[8]["value"]
        with self.assertRaisesRegex(EffectsError, r"child secondary-pointer actual store\.value"):
            actual._fixed(self.inputs, self.layout, boot)

    def test_reject_link_shifted_by_compressed_instruction(self):
        boot = deepcopy(self.inputs.boot)
        boot["phases"]["child"]["calls"][1][3] += 2
        with self.assertRaisesRegex(EffectsError, r"child C calls and actual return links"):
            actual._fixed(self.inputs, self.layout, boot)

    def test_reject_agreeing_w28_chronology_drift(self):
        from dataclasses import replace

        boot = deepcopy(self.inputs.boot)
        for c in boot["cohorts"].values():
            seq = c["initializer"]["sequence"]
            seq[17], seq[18] = seq[18], seq[17]  # the wait and the true resident sample
        with self.assertRaisesRegex(EffectsError, r"W28 parent measured initializer\.sequence"):
            actual._inherited(replace(self.inputs, boot=boot))


if __name__ == "__main__":
    unittest.main()
