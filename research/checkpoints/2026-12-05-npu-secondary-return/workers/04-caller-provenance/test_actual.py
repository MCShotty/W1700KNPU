"""Offline role 04 tests. The hosted check needs the four role 04 input paths."""

import json
import os
import struct
import unittest

import actual


class PrefixControls(unittest.TestCase):
    def setUp(self):
        # Synthetic RV32C prologue: frame, three word saves, a move, one C.LW.
        # Not a copy of the native prefixes; nothing in this fixture is run.
        body = struct.pack("<6H", 0x1141, 0xC422, 0xC226, 0x842A, 0x4104, 0xC606)
        code = bytearray(0xBEC0)
        self.records = {}
        self.edges = {}
        for entry, site, word, link in (
            (0x8400BD96, 0x8400BDA2, "ef80fffd", 0x8400BDA6),
            (0x8400BEA8, 0x8400BEB4, "ef80dfec", 0x8400BEB8),
        ):
            code[entry - actual.BASE:link - actual.BASE] = body + bytes.fromhex(word)
            self.edges[site] = {"owner": entry, "link": link}
            for index in (0, 17, 1023):
                self.records[f"{entry:08x}:{index}"] = {
                    "entry": entry, "site": site, "site_word": word, "index": index,
                    "caller_pcs": list(range(entry, site + 1, 2)),
                    "arrival": {"link": link, "public": 0x84004D80, "sp_delta": -16},
                    "source_link": 0x46510008, "stack_stores": [[-8, 4], [-12, 4], [-4, 4]],
                    "index_read_width": 4, "issued_ids": 0, "public_instructions_executed": 0,
                }
        self.images = dict.fromkeys(("selected", "parent", "child"), bytes(code))

    def test_synthetic_prefix_control(self):
        got = actual._arrivals(self.records, self.images, self.edges)
        self.assertEqual(got["matched_cases_by_image"], dict.fromkeys(self.images, 6))
        self.assertEqual(got["prefixes"]["8400bd96"]["arrival"]["link"], 0x8400BDA6)

    def test_changed_selected_prefix_fails_with_the_same_final_jal(self):
        image = bytearray(self.images["selected"])
        # Same instruction length and JAL, but the first save is to 12(sp), not 8(sp).
        image[0xBD98:0xBD9A] = struct.pack("<H", 0xC622)
        self.images["selected"] = bytes(image)
        with self.assertRaisesRegex(ValueError, "8400bd96:0 versus selected CODE"):
            actual._arrivals(self.records, self.images, self.edges)

    def test_incoming_link_cannot_be_used_as_generated_link(self):
        record = self.records["8400bea8:17"]
        record["arrival"]["link"] = record["source_link"]
        with self.assertRaisesRegex(ValueError, "8400bea8:17"):
            actual._arrivals(self.records, self.images, self.edges)


class HostedActual(unittest.TestCase):
    def test_checked_images_and_distinct_observations(self):
        if not any(os.environ.get(var) for var in ("W27_HERE", *actual.CODE_ENV.values())):
            self.skipTest("local role 04 inputs not configured")
        got = actual.check()
        self.assertLess(len(json.dumps(got).encode("utf-8")), 12 * 1024)
        images = ("selected", "parent", "child")
        statics = got["static_edges"]
        self.assertEqual(statics["loaded_matches_by_image"], dict.fromkeys(images, 19))
        self.assertEqual([e["pc"] for e in statics["edges"] if e["link"] is None], [0x8400B03E])
        self.assertEqual(got["w27_put_delta"]["different_bytes"], 82)
        self.assertFalse(got["selection"]["w27_production_selected"])
        self.assertEqual(len(got["existing_pop_hook_spans"]), 2)
        for hook in got["existing_pop_hook_spans"]:
            self.assertEqual(set(hook["span_sha256"]), set(images))
            self.assertEqual(hook["span_sha256"]["parent"], hook["span_sha256"]["child"])

        prefix_observations = got["public_prefix_observations"]
        self.assertEqual(prefix_observations["matched_cases_by_image"], dict.fromkeys(images, 6))
        self.assertEqual(prefix_observations["indices"], [0, 17, 1023])
        self.assertEqual(prefix_observations["public_instructions_executed_per_case"], 0)
        self.assertEqual(prefix_observations["issued_ids_per_case"], 0)
        for entry, site, link in ((0x8400BD96, 0x8400BDA2, 0x8400BDA6),
                                  (0x8400BEA8, 0x8400BEB4, 0x8400BEB8)):
            with self.subTest(entry=hex(entry)):
                row = prefix_observations["prefixes"][f"{entry:08x}"]
                self.assertEqual(row["caller_pcs"], list(range(entry, site + 1, 2)))
                self.assertEqual(row["arrival"], {"link": link, "public": 0x84004D80, "sp_delta": -16})
                self.assertEqual(row["stack_stores"], [[-8, 4], [-12, 4], [-4, 4]])
                self.assertEqual(row["index_read_width"], 4)
                self.assertEqual(set(row["prefix_sha256"]), set(images))

        cohorts = got["cold_resets"]["cohorts"]
        self.assertEqual(set(cohorts), {"parent", "child"})
        for row in cohorts.values():
            self.assertEqual(row["watched_direct_sites"], 19)
            self.assertEqual(row["direct_site_visits"], 0)
            self.assertFalse(any(row["secondary_visits"].values()))
            self.assertEqual({name for name, n in row["enclosing_entries"].items() if n},
                             {"caller-8400cb0e", "caller-8400e3fc"})


if __name__ == "__main__":
    unittest.main()
