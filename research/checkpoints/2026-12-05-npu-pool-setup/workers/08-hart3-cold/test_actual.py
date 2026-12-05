"""Use only the supplied read-only receipts and CODE; controls edit copies of summaries."""
from copy import deepcopy
import json
import unittest

import actual as a
import hart3 as h


class ActualHart3(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = a._env("W28_HERE") / "BOOT.json"
        cls.boot = h.parse(h.read_local(path))
        cls.row = cls.boot["workers"]["child"]["3"]
        cls.code = a._code("child")

    def test_check_joins_actual_histories_and_machine_bytes(self):
        out = a.check()
        self.assertLess(len(json.dumps(out).encode("utf-8")), 12 * 1024)
        self.assertEqual((out["hart"], out["physical"], out["observer_writes"]), (3, False, False))
        self.assertEqual(out["pins"]["w27_callers"], h.CALLERS_SHA)
        self.assertEqual(out["pins"]["source_lock_pin"], a.SOURCE_LOCK)
        self.assertTrue(out["w27"]["cohorts"]["child"]["code_bytes_verified"])
        self.assertIsNone(out["w27"]["incoming_call"])
        self.assertEqual(out["w27"]["return_status"], "unproven")
        self.assertEqual(out["listed_producer"]["status"], "listed-not-visited")
        self.assertEqual(out["device_handoff"], "not-observed")
        for side in ("parent", "child"):
            with self.subTest(cohort=side):
                old = out["w27"]["cohorts"][side]
                got = out["w28"]["cohorts"][side]
                rec = self.boot["workers"][side]["3"]
                self.assertEqual(old["first_hit"], dict(pc=0x8400e3fc, ra=0x84000a6c, visits=1))
                self.assertEqual(got["code_sha256"], self.boot["cohorts"][side]["pre"]["code"]["sha256"])
                call = got["incoming_call"]
                self.assertEqual((call["pc"], call["rd"], call["target"], call["link"]),
                                 (0x84000a68, 1, 0x8400e3fc, 0x84000a6c))
                self.assertTrue(call["sp_matches_entry"])
                jump = got["outgoing"]
                self.assertEqual((jump["pc"], jump["rd"], jump["target"], jump["arrivals"]),
                                 (0x8400e440, 0, 0x84045ad0, 1))
                self.assertFalse(jump["writes_link"])
                stream = got["owner_stream"]
                self.assertEqual(stream["visits"], sum(count for _, count in rec["pc_counts"]))
                self.assertEqual(stream["recomputed_sha256"], rec["owner_stream"])
                self.assertEqual(got["original_link_visits"], 0)
                self.assertEqual(got["listed_producer_visits"], 0)
                self.assertEqual(set(got["public_marker_visits"].values()), {0})
                self.assertFalse(got["registration_observed"])
                park = got["parking"]
                self.assertEqual((park["terminal_pc"], park["source_link"]), (0x840400b2, 0x84045b44))
                self.assertNotEqual(park["source_link"], call["link"])
                if a.PARK_FIELDS <= rec.keys():
                    self.assertEqual(park["callsite_fetches"], len(rec["park_call"]))
                    self.assertEqual(park["confirmed_arrivals"], len(rec["park_entry"]))
                    self.assertEqual(park["last_confirmed_target"], rec["park_entry"][-1][0])
                    self.assertEqual(park["park_link_visits"], len(rec["park_link_visits"]))
                    if not rec["park_link_visits"]:
                        self.assertEqual(park["resume_status"], "not-observed")
                else:
                    self.assertIsNone(park["confirmed_arrivals"])
                    self.assertEqual(park["resume_status"], "unmeasured")

    def test_decoded_outgoing_jal_without_target_observation_is_rejected(self):
        edited = deepcopy(self.row)
        edited["outgoing"][0]["arrivals"] = 0  # leave the issued word, PC and target intact
        with self.assertRaisesRegex(h.EvidenceError, "confirmed outgoing arrival"):
            a._worker(edited, self.code)

    def test_owner_stream_digest_is_checked_not_repeated(self):
        edited = dict(self.row, owner_stream="0" * 64)
        with self.assertRaisesRegex(h.EvidenceError, "owner stream hash mismatch"):
            a._worker(edited, self.code)

    def test_missing_optional_park_hooks_are_not_zero_resumptions(self):
        sliced = {key: val for key, val in self.row.items() if key not in a.PARK_FIELDS}
        park = a._worker(sliced, self.code)["parking"]
        self.assertGreater(park["park_visits"], 0)
        for field in ("callsite_fetches", "confirmed_arrivals", "park_link_visits"):
            self.assertIsNone(park[field])
        self.assertEqual(park["resume_status"], "unmeasured")

    def test_parking_target_observation_needs_corresponding_issue(self):
        if not a.PARK_FIELDS <= self.row.keys():
            self.skipTest("this supplied BOOT has the earlier parking summary")
        edited = deepcopy(self.row)
        edited["park_entry"][0][3] = len(edited["park_call"])
        with self.assertRaisesRegex(h.EvidenceError, "parking arrival issue index"):
            a._worker(edited, self.code)


if __name__ == "__main__":
    unittest.main()
