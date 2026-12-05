"""Measured slot/stop check plus a metadata-only regression for W29 paths."""
import hashlib
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest

from actual import EvidenceError, _check_predecessors, check


class PreinstalledSlotTest(unittest.TestCase):
    def test_measured_preinstalled_slot_and_stop(self):
        report = check()
        self.assertEqual(report["predecessor_files"], {
            "previous": "PROVIDER.json", "guest_previous": "DELIVERY.json",
        })
        outer = report["outer_boundary"]
        self.assertEqual(outer["additional_requests"], 0)
        self.assertIs(outer["primary_returned"], False)
        self.assertEqual(set(outer["cohorts"]), {"parent", "child"})
        for side, row in outer["cohorts"].items():
            with self.subTest(side=side):
                self.assertEqual(row["slot_initial"], "provider-session")
                self.assertIs(row["slot_preinstalled"], True)
                self.assertEqual(row["native_slot_reads"], 1)
                self.assertEqual(row["slot_writes"], 0)
                self.assertEqual(row["observed_indirect_calls"], 1)
                self.assertEqual(row["indirect_register"], 1)
                self.assertEqual(row["receiver"], "published-provider")
                self.assertEqual(row["observed_session_entry"], "airoha_npu_wlan_init_session")
                self.assertEqual(row["success_prefix_words"], 4)
                stop = row["next_call"]
                self.assertEqual(stop["symbol"], "npu_linux_control_exchange")
                self.assertEqual(stop["operation"], "BIND")
                self.assertIs(stop["entered"], False)
                self.assertIs(stop["returned"], False)

    def test_predecessor_file_roles(self):
        # Tiny receipt metadata only: no code, trace, or request data.
        provider = b'{"role": "provider"}\n'
        delivery = b'{"role": "delivery"}\n'
        pins = {"previous": hashlib.sha256(provider).hexdigest(),
                "guest_previous": hashlib.sha256(delivery).hexdigest()}
        names = {"previous": "PROVIDER.json", "guest_previous": "DELIVERY.json"}
        correct = {"PROVIDER.json": provider, "DELIVERY.json": delivery}
        cases = (
            ("exact named files; no host completion needed", correct, None),
            ("provider bytes only in completion", {"HOST_COMPLETION.json": provider,
                                                  "DELIVERY.json": delivery}, "PROVIDER.json"),
            ("delivery bytes only in an unrelated receipt", {"PROVIDER.json": provider,
                                                             "UNRELATED.json": delivery}, "DELIVERY.json"),
            ("swapped named contents", {"PROVIDER.json": delivery,
                                       "DELIVERY.json": provider}, "PCI.previous"),
            ("named delivery changed only in whitespace, with a matching decoy",
             {**correct, "DELIVERY.json": delivery.rstrip(), "UNRELATED.json": delivery},
             "PCI.guest_previous"),
        )
        for case, files, bad in cases:
            with self.subTest(case=case), TemporaryDirectory() as tmp:
                earlier = Path(tmp)
                for name, data in files.items():
                    (earlier / name).write_bytes(data)
                if bad is None:
                    self.assertEqual(_check_predecessors(pins, earlier), names)
                else:
                    with self.assertRaisesRegex(EvidenceError, re.escape(bad)):
                        _check_predecessors(pins, earlier)


if __name__ == "__main__":
    unittest.main()
