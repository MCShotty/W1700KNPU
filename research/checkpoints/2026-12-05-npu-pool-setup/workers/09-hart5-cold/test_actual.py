"""W28 read-only qualification tests. Negative controls edit only receipt copies."""
from copy import deepcopy
import json
import unittest

import actual
from hart5 import Contradiction, verify


def worker(boot, side="child"):
    return boot["workers"][side]["5"]


class ActualHart5Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.boot, cls.pair, cls.images = actual._read_inputs()

    def qualify(self, boot):
        return actual._qualify(boot, self.pair, self.images)

    def test_actual_parent_and_child(self):
        report = actual.check()
        self.assertEqual(report["status"], "consistent")
        self.assertTrue(report["same_recorded_owner_window"])
        self.assertEqual(report["registration"], "not-observed")
        self.assertEqual(report["external_delivery"], "not-observed")
        self.assertEqual(report["liveness"], "not-established")
        self.assertLess(len(json.dumps(report, allow_nan=False).encode("utf-8")), 12 * 1024)
        for side, build_key in (("parent", "parent_code"), ("child", "code")):
            with self.subTest(side=side):
                r, got = worker(self.boot, side), report["sides"][side]
                self.assertEqual(got["code_sha256"], self.pair["build"][build_key])
                self.assertEqual((got["caller_pc"], got["entry_pc"], got["entry_ra"]),
                                 (0x8400E7FC, 0x8400CB0E, 0x8400E800))
                self.assertEqual(got["entry_sp"], r["caller"][0][2])
                self.assertEqual(got["public_call"], "confirmed")
                self.assertEqual(got["owner_instruction_visits"], sum(n for _, n in r["pc_counts"]))
                self.assertEqual(got["owner_stream_sha256"], r["owner_stream"])
                tail = got["tail"]
                self.assertEqual((tail["pc"], tail["rd"], tail["target"]), (0x8400CB3E, 0, 0x84044FA8))
                self.assertEqual(tail["ordinal"], got["owner_instruction_visits"])
                self.assertEqual((got["outgoing_issued"], got["outgoing_arrivals"]), (1, 1))
                self.assertIsNone(got["pending"])
                original = r["original_link_visits"]
                self.assertEqual(got["original_link_visits"], len(original))
                self.assertEqual(got["original_resume"], "observed" if original else "no-observation")
                self.assertEqual(got["park"], "observed")
                parking = got["parking_calls"]
                if "park_call" not in r:
                    self.assertEqual(parking, {"capture": "not-supplied"})
                    continue
                fetches, arrivals, visits = (len(r[key]) for key in
                                              ("park_call", "park_entry", "park_link_visits"))
                self.assertEqual(parking["capture"], "supplied")
                self.assertEqual(parking["call_fetches"], fetches)
                self.assertEqual(parking["arrivals"], arrivals)
                self.assertEqual(parking["unmatched_fetches"], fetches - arrivals)
                self.assertEqual(parking["first_arrival_pc"], r["park_entry"][0][0])
                self.assertEqual(parking["link_visits"], visits)
                self.assertEqual(parking["source_link_visit"], "observed" if visits else "no-observation")

    def test_fetch_without_target_confirmation_is_not_qualified(self):
        edited = deepcopy(self.boot)
        r = worker(edited)
        tail = r["outgoing"][0]
        tail["arrivals"] = 0
        r["pending"] = [tail[k] for k in ("pc", "target", "rd")]
        # The baseline can describe an unresolved fetch. That is not enough
        # to qualify this pair even with the observed park/snapshot unchanged.
        base = verify({k: v for k, v in r.items() if k not in actual.PARK_FIELDS}, self.images["child"])
        self.assertEqual((base["outgoing_issued"], base["outgoing_arrivals"]), (1, 0))
        with self.assertRaisesRegex(Contradiction, "confirmed outgoing arrival required"):
            self.qualify(edited)

    def test_stream_hash_and_image_are_checked(self):
        edited = deepcopy(self.boot)
        r = worker(edited)
        digest = r["owner_stream"]
        r["owner_stream"] = ("1" if digest[0] == "0" else "0") + digest[1:]
        with self.assertRaisesRegex(Contradiction, "owner_stream digest"):
            self.qualify(edited)
        swapped = dict(self.images, parent=self.images["child"])
        with self.assertRaisesRegex(Contradiction, "parent hart 5: CODE"):
            actual._qualify(self.boot, self.pair, swapped)

    def test_omitted_extension_is_not_a_zero_count_but_partial_is_invalid(self):
        edited = deepcopy(self.boot)
        for side in actual.SIDES:
            for key in actual.PARK_FIELDS:
                worker(edited, side).pop(key, None)
        report = self.qualify(edited)
        for side in actual.SIDES:
            self.assertEqual(report["sides"][side]["parking_calls"], {"capture": "not-supplied"})
            self.assertEqual(report["sides"][side]["outgoing_arrivals"], 1)
        worker(edited)["park_call"] = []  # Deliberately incomplete schema, not an added event.
        with self.assertRaisesRegex(Contradiction, "partial parking observation fields"):
            self.qualify(edited)

    def test_parking_samples_are_checked_when_supplied(self):
        sides = [side for side in actual.SIDES if "park_call" in worker(self.boot, side)]
        if not sides:
            self.skipTest("this BOOT has no extended parking samples")
        for side in sides:
            r = worker(self.boot, side)
            first = r["park_entry"][0]
            case_edits = [
                ("park_call", first[3], 1, r["park_call"][first[3]][1] ^ 0x80, "park_call site, word"),
                ("park_entry", 0, 3, len(r["park_call"]), "park_entry issue_index"),
                ("park_entry", 0, 1, first[1] ^ 2, "park_entry PC, RA or SP"),
                ("park_entry", 0, 2, first[2] ^ 4, "park_entry PC, RA or SP"),
            ]
            if r["park_link_visits"]:
                case_edits.append(("park_link_visits", 0, 0, actual.PARK_SITE, "park_link_visits PC"))
            for field, row, col, bad, why in case_edits:
                with self.subTest(side=side, field=field, column=col):
                    edited = deepcopy(self.boot)
                    worker(edited, side)[field][row][col] = bad
                    with self.assertRaisesRegex(Contradiction, why):
                        self.qualify(edited)


if __name__ == "__main__":
    unittest.main()
