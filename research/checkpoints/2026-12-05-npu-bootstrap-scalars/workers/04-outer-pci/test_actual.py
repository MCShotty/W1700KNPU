import json
import unittest

from actual import VerificationError, _boundary, check


class ActualTests(unittest.TestCase):
    def test_measured_elfs_and_paired_receipts(self):
        result = check()  # Required mounts: a missing artifact fails the test.
        json.dumps(result, allow_nan=False)
        self.assertEqual(result["verified_elfs"], 4)
        self.assertEqual(result["verified_bodies"], 8)
        self.assertIs(result["physical"], False)
        self.assertEqual(set(result["cohorts"]), {"parent", "child"})
        for side, run in result["cohorts"].items():
            with self.subTest(side=side):
                self.assertEqual((run["direct_calls"], run["indirect_calls"]), (11, 1))
                self.assertEqual((run["commands"], run["shared_loop_link_visits"]), (6, 4))
                self.assertIs(run["companion_returned"], True)
                self.assertIs(run["primary_returned"], False)
                self.assertEqual(run["inner_return_result"], 0)
                self.assertEqual(run["inner_resumed_in"], "airoha_npu_wlan_init_session")

    def test_receipt_cannot_promote_the_inner_return_to_an_outer_return(self):
        # Metadata-only fixture: these are receipt field names and event tags,
        # with dummy PCs. This is not a substitute for verifying native RET.
        pci, get, mt76 = "mt7996_pci_probe", "airoha_npu_get", "mt76_npu_init"
        session = "airoha_npu_wlan_init_session"
        events = [
            ["enter", pci, "companion"], ["enter", pci, "primary"],
            ["enter", "mt7996_mmio_probe"], ["enter", "mt76_alloc_device"],
            ["enter", mt76], ["enter", get], ["lookup-ret", get], ["lookup-resume", mt76],
            ["enter", session], ["enter", "airoha_npu_wlan_init_memory"],
            *([["enter", "airoha_npu_wlan_cmd_with_retry"]] * 6),
            ["inner-resume", session],
        ]
        link = 0x20
        meta = {
            "events": events, "trace": [s for tag, s, *_ in events if tag == "enter"],
            "companion_returned": True, "primary_returned": False,
            "zero_radio_before_pci": True, "endpoint_entered": False, "physical": False,
            "inner_return": {"pc": 0x10, "link": link, "result": 0},
        }
        self.assertEqual(_boundary(meta, link), 0x10)
        for reason, edits in (
            ("companion did not return", {"companion_returned": False}),
            ("entry roles reversed", {"events": [events[1], events[0], *events[2:]]}),
            ("primary falsely returned", {"primary_returned": True}),
            ("outer return appended", {"events": [*events, ["return", pci, "primary"]]}),
            ("wrong resume link", {"inner_return": dict(meta["inner_return"], link=0x24)}),
            ("nonzero result", {"inner_return": dict(meta["inner_return"], result=1)}),
        ):
            with self.subTest(reason=reason), self.assertRaises(VerificationError):
                _boundary(dict(meta, **edits), link)


if __name__ == "__main__":
    unittest.main()
