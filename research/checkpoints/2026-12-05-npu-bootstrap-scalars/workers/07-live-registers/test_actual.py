"""Actual local receipt test plus focused synthetic regressions for role 07."""

import hashlib
import json
import unittest
from copy import deepcopy

import actual


def _reg_record(words):
    packed = b"".join(word.to_bytes(4, "little") for word in words)
    return {"gpr": hashlib.sha256(packed).hexdigest(), "ra": words[1], "sp": words[2]}


def _unit_inputs():
    # Fabricated words and links, not an excerpt from W30_REGISTERS.
    links = {"band0": 0x1200, "force": 0x1300}
    force_log_link = 0x8400DB0A
    band, store, first, second = [list(range(32)) for _ in range(4)]
    band[1], band[12] = links["band0"], 0x2000
    store[1] = first[1] = links["force"]
    store[10] = 0x100  # SB uses the low byte, not all of a0.
    second[1], second[15] = force_log_link, 0
    band_after, first_after = band.copy(), first.copy()
    band_after[12], first_after[15] = 9003, 0
    pairs = {"band": (band, band_after), "store": (store, store),
             "first": (first, first_after), "second": (second, second),
             "third": (second, second)}
    capture = {side: {site: {"before": before.copy(), "after": after.copy()}
                      for site, (before, after) in pairs.items()}
               for side in ("parent", "child")}
    cohorts = {side: {"sites": {site: {phase: _reg_record(words) for phase, words in cuts.items()}
                               for site, cuts in sites.items()}} for side, sites in capture.items()}
    native = {
        "band": 0x32B60613,   # addi x12,x12,0x32b
        "store": 0xFAA78423,  # sb x10,-0x58(x15)
        "first": 0xF9C7C783,  # lbu x15,-0x64(x15)
        "second": 0x00044783, # lbu x15,0(x8)
        "third": 0x00044783,
    }
    flags = {side: dict.fromkeys(("store", "first", "second", "third"), 0) for side in capture}
    return capture, cohorts, native, flags, links


class ActualTests(unittest.TestCase):
    def test_local_measured_inputs(self):
        result = actual.check()  # No fixture fallback, skip, or environment mock.
        expected = {
            "replacement_sites": 5, "vector_hashes": 20, "native_window_effects": 10,
            "cut_pairs": 10, "register_pairs": 320, "adjacent_cut_pairs": 2,
            "recorded_leaf_links": 5, "route_rejoin_words": 5,
            "recorded_diagnostic_resumes": 4, "stack_memory_compared": False,
            "force_setter_return_checked": False,
        }
        # A future regression must not get a raw/extra field printed by a test diff.
        self.assertTrue(type(result) is dict and result == expected, "unexpected summary")
        self.assertEqual(json.loads(json.dumps(result, allow_nan=False)), expected)

    def test_redigested_x27_mutations_in_unit_data(self):
        inputs = _unit_inputs()
        self.assertEqual(actual._check_vectors(*inputs)["vector_hashes"], 20)

        capture, reports, native, flags, links = deepcopy(inputs)
        # With both sides mutated identically, the hashes and parent/child
        # comparisons agree. An unexpected change at the store still fails.
        for side in ("parent", "child"):
            words = capture[side]["store"]["after"]
            words[27] ^= 0x100
            reports[side]["sites"]["store"]["after"] = _reg_record(words)
        with self.assertRaisesRegex(actual.EvidenceError, "store: wrong native GPR delta"):
            actual._check_vectors(capture, reports, native, flags, links)

        capture, reports, native, flags, links = deepcopy(inputs)
        # With both phases mutated on just one side, the per-window deltas
        # still agree; the full cross-image cut check must catch the mismatch.
        for phase in ("before", "after"):
            words = capture["child"]["store"][phase]
            words[27] ^= 0x100
            reports["child"]["sites"]["store"][phase] = _reg_record(words)
        with self.assertRaisesRegex(actual.EvidenceError, "parent/child GPR mismatch"):
            actual._check_vectors(capture, reports, native, flags, links)

    def test_metadata_only_recorded_resume_is_required_for_final_claim(self):
        # No CODE or GPR data: this is a regression for the claim that the
        # diagnostic resumed at the link, not just that it carried that link.
        link = 0x8400DB0A
        rows = [{"pc": 0x8400DB06, "sink": 0x840048F4, "backend": "modeled-logger",
                 "tail": False, "line": None, "link": link, "resumed": link}]
        actual._diagnostic(rows, "force", link)
        rows[0]["resumed"] += 4
        with self.assertRaisesRegex(actual.EvidenceError, "wrong recorded resumed"):
            actual._diagnostic(rows, "force", link)


if __name__ == "__main__":
    unittest.main()
