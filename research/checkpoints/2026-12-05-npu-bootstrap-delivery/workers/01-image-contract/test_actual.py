"""Mandatory mounted-artifact test and small in-memory verifier controls."""
from dataclasses import replace
import json
import struct
import unittest

from actual import BASE, STOCK, ContractError, Section, _direct, _mapped, _overlay, _parcels, check


class ActualTest(unittest.TestCase):
    def test_mounted_code(self):
        result = check()
        self.assertEqual(json.loads(json.dumps(result, allow_nan=False)), result)
        self.assertEqual(result["wrappers"], 6)
        self.assertEqual(result["public_bytes"], 142)
        self.assertEqual(result["changed_code_bytes"], 147)
        tx = result["txcheck"]
        self.assertEqual(tx["diagnostic_link"], 0x8400FBA4)
        self.assertEqual(tx["donor_link"], 0x8400FBAA)
        self.assertEqual(tx["route"], 0x8405C018)
        self.assertEqual(tx["dispatch_link"], tx["donor_link"])
        self.assertTrue(tx["route"] < tx["reader_link"] < tx["route"] + 24)
        self.assertEqual(tx["native_entry"], 0x8400E30E)
        self.assertEqual(tx["native_ra"], tx["dispatch_link"])


class PureControls(unittest.TestCase):
    def test_same_link_does_not_credit_the_wrong_direct_target(self):
        # Independent toy parcels at 0x1000: c.nop then a 32-bit JAL at 0x1002.
        def call(word):
            return _parcels(struct.pack("<HI", 0x0001, word), 0x1000)[0x1002]

        old = call(0xFFDFF0EF)  # jal ra,-4
        new = call(0x008000EF)  # jal ra,+8
        self.assertEqual(_direct(old, 1, 0x0FFE, "donor"), 0x1006)
        self.assertEqual(_direct(new, 1, 0x100A, "route"), 0x1006)
        with self.assertRaisesRegex(ContractError, "wrong direct JAL target"):
            _direct(old, 1, 0x100A, "route")
        with self.assertRaisesRegex(ContractError, "link register"):
            _direct(call(0x0080006F), 1, 0x100A, "route")  # jal x0,+8

    def test_fixed_halfword_placement_is_not_rounded(self):
        key = ".cb_pkt"
        pc, size = STOCK[key]
        section = Section(1, key, 1, 6, pc, 0, size, 0, 4, 0)
        layout = {key: (pc, size)}
        self.assertEqual(_mapped((section,), layout, 0x60000), {key: section})
        with self.assertRaisesRegex(ContractError, "placement or span"):
            _mapped((replace(section, pc=pc + 2),), layout, 0x60000)

    def test_measures_inequality_and_checks_the_trailing_gap(self):
        sections = [(BASE + 2, b"XDyF")]
        self.assertEqual(_overlay(b"abCDEFgh", b"abXDyFgh", sections), 2)
        with self.assertRaisesRegex(ContractError, "changed CODE gap"):
            _overlay(b"abCDEFgh", b"abXDyFgi", sections)


if __name__ == "__main__":
    unittest.main()
