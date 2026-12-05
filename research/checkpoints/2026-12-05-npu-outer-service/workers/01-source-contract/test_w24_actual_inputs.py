"""Optional receipt integration test; baseline discovery needs no artifact."""
from collections import Counter
import os
import unittest

from w24_contract import actual_inputs


@unittest.skipUnless(os.environ.get("W24_ELF"), "optional pinned artifact: W24_ELF not set")
class PinnedW24(unittest.TestCase):
    def test_pinned_section_and_link_contract(self):
        report = actual_inputs()
        self.assertEqual(report["elf_sha256"], "39b2d1a1d206e04f03f0f2cd4ee898028b7eeb0deca205747e932ad2dc1e1aa5")
        self.assertEqual({name: (s["pc"], s["bytes"]) for name, s in report["sections"].items()}, {
            ".outer_entry": (0x84009DA4, 4), ".outer_dispatch": (0x84058800, 20), ".outer_text": (0x84058814, 490),
        })
        self.assertEqual(Counter(site["target"] for site in report["calls"]), {
            0x84004C16: 1, 0x84004B96: 1, 0x8400BAD6: 1, 0x84057400: 1, 0x84057200: 2,
        })
        if os.environ.get("W24_PARENT_CODE"):
            self.assertEqual(report["parent"]["overlay_sha256"],
                             "493f96396713f8d23fd77ad17dc2e40a56a23624f64b88642cc1c4ea784123ab")
        else:
            self.assertIsNone(report["parent"])


if __name__ == "__main__":
    unittest.main()
