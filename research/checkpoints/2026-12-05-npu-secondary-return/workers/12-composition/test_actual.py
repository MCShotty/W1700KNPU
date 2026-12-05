"""Qualification against the host replay plus a no-input inventory control."""

import json
import os
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import actual


class InventoryControl(unittest.TestCase):
    def test_full_secondary_arc_can_have_equal_cursors(self):
        small, n = 0x46240100, actual.S.capacity
        cursor = (n-1).to_bytes(2, "little")
        slots = struct.pack(f"<{n}H", *range(n))
        photo = {actual.S_CONSUMER: cursor, actual.S.producer: cursor, small: slots}
        ids = actual._resident(photo, small, n, "full control")
        self.assertEqual(ids, (n-1,) + tuple(range(n-1)))
        photo[small] = b"\x01\x00" + slots[2:]  # two copies of ID 1 in the resident arc
        with self.assertRaisesRegex(ValueError, "duplicate resident secondary ID"):
            actual._resident(photo, small, n, "duplicate control")


@unittest.skipUnless(os.getenv("W27_REPLAY"), "requires the local qualification replay")
class Qualification(unittest.TestCase):
    def test_actual_dual_coverage_and_phase_returns(self):
        report = actual.check()
        self.assertEqual((report["schedules"], report["image_histories"], report["returns"],
                          report["commuting_pairs_per_image"]), (12, 24, 48, 6))
        self.assertIs(report["physical"], False)
        self.assertEqual(report["device_owned_ids"], 0)
        self.assertLess(len(json.dumps(report, separators=(",", ":")).encode()), 12*1024)
        cases = report["cases"]
        self.assertEqual(set(cases), {f"h{h}:{p}:{ops}" for h in (0, 2, 7)
                                      for p in (0, 1) for ops in ("SR", "RS")})
        for name, case in cases.items():
            with self.subTest(name=name):
                hart, bit, ops = name.split(":")
                present = bit == "1"
                other = cases[f"{hart}:{bit}:{ops[::-1]}"]
                self.assertNotEqual(case["program"], other["program"])
                phases = case["phases"]
                self.assertEqual("".join(p["op"] for p in phases), ops)
                self.assertEqual([p["resume"] for p in phases], [0x46510010, 0x46510020])
                per_op = {"S": 12+2*present, "R": 13+2*present}
                self.assertEqual([p["event_end"] for p in phases],
                                 [per_op[ops[0]], per_op["S"]+per_op["R"]])
                resident = 5 if present else 16383
                for phase in phases:
                    sec = phase["op"] == "S"
                    resident += sec
                    self.assertEqual(phase["secondary_resident"], resident)
                    self.assertEqual(phase["stores"], 5+present)
                    self.assertEqual(phase["producer"], (0 if present else 16383) if sec else
                                     (28671 if present else 0))
                    self.assertEqual(phase["total"], 42 if sec and not present else 0)
                    self.assertEqual(phase["stat"], [0xffffffff, 0] if present else None)
                    self.assertEqual(phase["slot_change"][2], (16383 if present else 16382) if sec else 28671)

    def test_actual_rejects_a_cut_shifted_into_the_next_call(self):
        # Alter parsed views only, after the real index digest gate. Make the
        # public cut agree with the bad raw cut to exercise the phase check,
        # not just a cross-file equality check. No fixture files are written.
        name = "h0:0:RS"
        indexed = actual._indexed

        def shifted_index(*args):
            index = indexed(*args)
            for obs in index["dual"][name]["raw"].values():
                obs["stages"][0][0] += 1
            return index

        def shifted_loads(buf):
            doc = json.loads(buf)
            if doc.get("kind") == "dual":
                doc["cases"][name]["returns"][0]["events"] += 1
            return doc

        with patch.object(actual, "json", SimpleNamespace(loads=shifted_loads, dumps=json.dumps)), \
             patch.object(actual, "_indexed", side_effect=shifted_index):
            with self.assertRaisesRegex(ValueError, "phase access count at return cut"):
                actual.check()


if __name__ == "__main__":
    unittest.main()
