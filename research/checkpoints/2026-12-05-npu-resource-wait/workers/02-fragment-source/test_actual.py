"""Run role-02 qualification against the mounted artifacts, without skips."""

import json
import os
import unittest
from unittest.mock import patch

import actual
from reference import InvalidEvidence, MissingEvidence


class ActualTest(unittest.TestCase):
    def test_mounted_artifacts(self):
        report = actual.check()
        self.assertEqual(report, json.loads(json.dumps(report, allow_nan=False)))
        self.assertEqual(report["status"], "verified")
        self.assertTrue(report["w31_parent_pin_checked"])
        self.assertEqual(report["reference_elf_sha256"],
                         "b745f10da4d3b375bcb13aca6aee46ed9ee62f98bb9c62593a70ca4795fcbef9")
        comparisons = report["comparisons"]
        self.assertEqual(set(comparisons), {"stock_elf", "parent", "shipping"})
        self.assertEqual(comparisons["stock_elf"]["sha256"],
                         "7adc3b90aed6eff119047814681d5ede1a786547a2187007fb138871c6830751")
        self.assertTrue(all(c["matching_fragments"] == 2 for c in comparisons.values()))
        first, retry = report["fragments"]
        keys = ("load", "branch_pc", "branch", "displacement", "taken", "fallthrough")
        self.assertEqual(tuple(first[k] for k in keys),
                         ("c.lw a5,0(s0)", "0x84004f0c", "c.bnez", 14,
                          "0x84004f1a", "0x84004f0e"))
        self.assertEqual(tuple(retry[k] for k in keys),
                         ("c.lw a5,0(s0)", "0x84004f18", "c.beqz", -10,
                          "0x84004f0e", "0x84004f1a"))
        for frag in (first, retry):
            self.assertEqual((frag["zero"], frag["nonzero"]), ("0x84004f0e", "0x84004f1a"))

        delay = report["delay"]
        self.assertEqual(set(delay["compared"]), {"parent", "shipping", "child"})
        keys = ("argument_a0", "call_pc", "direct_target", "link_pc")
        self.assertEqual(tuple(delay[k] for k in keys), (100, "0x84004f12", "0x8400420a", "0x84004f16"))
        self.assertEqual(delay["extent"], ["0x84004f0e", "0x84004f16"])
        candidate = report["candidate"]
        keys = ("section", "pc", "bytes", "instruction", "target", "symbol")
        self.assertEqual([tuple(r[k] for k in keys) for r in candidate["redirects"]], [
            (".rw_first", "0x84004f0a", 4, "jal x0", "0x8405d000", "w31_wait_route"),
            (".rw_retry", "0x84004f16", 4, "jal x0", "0x8405d000", "w31_wait_route"),
        ])
        self.assertEqual(candidate["different_code_bytes"], 54)

        owner = report["setup_builder"]
        self.assertEqual(owner["generation"], "2026-12-05-npu-pool-setup")
        self.assertEqual(owner["extent"], ["0x84004e76", "0x84004f4a"])
        self.assertEqual((owner["bytes"], owner["changed"], owner["unchanged_outside_spans"]),
                         (212, 8, 204))
        self.assertEqual(owner["allowed_spans"], [
            ["0x84004f0a", "0x84004f0e"], ["0x84004f16", "0x84004f1a"],
        ])
        self.assertEqual(owner["before_sha256"],
                         "5bb6c2b8af01dfcde80c8a78defdd7257f36e84035da6b9bd90512f84ff11ff2")
        self.assertEqual(owner["after_sha256"],
                         "3e77b1b20c9a933d9fe3ea51c9d29d804bfba559b14227309b977540dafac469")

    def test_missing_elf_role_does_not_pass(self):
        for role in ("W31_STOCK_ELF", "W31_REFERENCE_ELF", "W31_ELF"):
            with self.subTest(role=role), patch.dict(os.environ, {role: ""}):
                with self.assertRaisesRegex(MissingEvidence, role):
                    actual.check()

    def test_swapping_original_elf_roles_is_rejected(self):
        stock, independent = (os.environ[role] for role in ("W31_STOCK_ELF", "W31_REFERENCE_ELF"))
        with patch.dict(os.environ, {"W31_STOCK_ELF": independent, "W31_REFERENCE_ELF": stock}):
            with self.assertRaisesRegex(InvalidEvidence, r"W31_STOCK_ELF: .*SOURCE\.reference_elf"):
                actual.check()


if __name__ == "__main__":
    unittest.main()
