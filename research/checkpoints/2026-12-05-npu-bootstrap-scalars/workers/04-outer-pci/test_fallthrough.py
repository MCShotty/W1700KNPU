import unittest
from unittest.mock import patch

from actual import VerificationError, _json, _read, _root, check
from fallthrough import _no_execution


class FallthroughTests(unittest.TestCase):
    def test_actual_stop_in_the_relocated_provider(self):
        result = check()  # The measured receipts and ELF mounts are required.
        outer = result["outer_boundary"]
        self.assertEqual(outer["additional_requests"], 0)
        self.assertIs(outer["physical"], False)
        self.assertIs(outer["primary_returned"], False)
        self.assertEqual(set(outer["cohorts"]), {"parent", "child"})
        for side, run in outer["cohorts"].items():
            with self.subTest(side=side):
                self.assertEqual(run["success_prefix"], [
                    [302005472, 0x2a0003f6],  # MOV W22, W0
                    [302005476, 0x35fff980],  # CBNZ W0, error
                    [302005480, 0xaa1703e0],  # MOV X0, X23
                    [302005484, 0x52800021],  # MOVZ W1, #1
                ])
                self.assertEqual(run["error_branch"], {"pc": 302005476, "target": 302005268, "taken": False})
                stop = run["next_call"]
                self.assertEqual((stop["pc"], stop["word"], stop["target"]), (302005488, 0x94000d18, 302018896))
                self.assertEqual(stop["symbol"], "npu_linux_control_exchange")
                self.assertEqual((stop["operation"], stop["prepared_w1"]), ("BIND", 1))
                self.assertIs(stop["entered"], False)
                self.assertIs(stop["returned"], False)
                pci = result["cohorts"][side]
                self.assertEqual((pci["direct_calls"], pci["indirect_calls"], pci["commands"]), (11, 1, 6))

    def test_actual_code_rejects_agreeing_but_edited_cohorts(self):
        # Change only the parsed receipt in memory. Both cohorts report the
        # same edit; the real code bytes and other receipts stay untouched.
        for field, reason in (("prefix", "observed success prefix"), ("target", "observed next call")):
            def edited_json(path):
                receipt = _json(path)
                if path.name == "OUTER_BOUNDARY.json":
                    for run in receipt["cohorts"].values():
                        if field == "prefix":
                            run["success_prefix"][3][1] ^= 1 << 5
                        else:
                            run["next_call"]["target"] += 4
                return receipt

            with self.subTest(field=field), patch("actual._json", side_effect=edited_json):
                with self.assertRaisesRegex(VerificationError, reason):
                    check()

    def test_outer_receipt_links_raw_pci_bytes(self):
        pci_path = _root("W30_HERE") / "PCI.json"

        def changed_read(path):
            data = _read(path)
            return data + b"\n" if path == pci_path else data

        # One trailing newline changes the receipt digest, not its parsed data.
        with patch("actual._read", side_effect=changed_read):
            with self.assertRaisesRegex(VerificationError, "link the raw PCI and EFFECTS"):
                check()

    def test_metadata_only_cannot_promote_stop_to_execution(self):
        # Flag validation in isolation: no instruction, payload, or ELF fixture.
        outer = {"physical": False, "primary_returned": False, "additional_requests": 0}
        stop = {"entered": False, "returned": False}
        _no_execution(outer, stop)
        for outer_edits, stop_edits in (
            ({"additional_requests": 1}, {}),
            ({"additional_requests": False}, {}),
            ({"primary_returned": True}, {}),
            ({"physical": True}, {}),
            ({}, {"entered": True}),
            ({}, {"returned": True}),
            ({}, {"entered": 0}),
        ):
            with self.subTest(outer=outer_edits, stop=stop_edits), self.assertRaises(VerificationError):
                _no_execution(dict(outer, **outer_edits), dict(stop, **stop_edits))


if __name__ == "__main__":
    unittest.main()
