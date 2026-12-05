"""Check the ELF roles with full-file hashes independent of actual's reader."""

from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import unittest

import actual
import contract as c


class ArtifactRolesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(os.environ["W30_HERE"])
        cls.pair, cls.linked, cls.source = (
            json.loads((root / name).read_bytes())
            for name in ("PAIR.json", "LINKED.json", "SOURCE.json")
        )
        cls.stock = sha256(Path(os.environ["W30_STOCK_ELF"]).read_bytes()).hexdigest()
        cls.independent = sha256(Path(os.environ["W30_REFERENCE_ELF"]).read_bytes()).hexdigest()
        cls.candidate = sha256(Path(os.environ["W30_ELF"]).read_bytes()).hexdigest()

    def test_mounted_elfs_match_receipt_roles(self):
        self.assertEqual(self.stock, "bdeb87d193426c080f2a3f3a0df257ba59547401888b59b51242b420965af80b")
        self.assertEqual(self.source["reference_elf"], self.stock)
        self.assertEqual(self.pair["build"]["reference_elf"], self.stock)

        self.assertEqual(self.independent, "14dd1b003bc5a0cafe07debc87a0edce849b53e9e502efcfbf0fcb4d0571a6f4")
        self.assertEqual(self.source["independent_elf"], self.independent)

        self.assertEqual(self.candidate, "efe6bc4d9548da7465bd4d3ae09599551a66abcbf15eee59c2998108149269db")
        self.assertEqual(self.source["candidate_elf"], self.candidate)
        self.assertEqual(self.pair["build"]["elf"], self.candidate)
        self.assertEqual(self.linked["elf"], self.candidate)
        self.assertEqual(actual.check()["elf_sha256"], {
            "original": self.stock, "reference": self.independent, "candidate": self.candidate,
        })

    def test_misassigned_digests_are_rejected(self):
        measured = actual._measure()
        # Change only in-memory receipt fields, never the files or mount names.
        for name, field, wrong_digest in (
            ("PAIR.build", "reference_elf", self.independent),
            ("SOURCE", "reference_elf", self.independent),
            ("SOURCE", "independent_elf", self.stock),
            ("PAIR.build", "elf", self.stock),
            ("SOURCE", "candidate_elf", self.stock),
            ("LINKED", "elf", self.stock),
        ):
            label = f"{name}.{field}"
            with self.subTest(field=label):
                pair, linked, source = deepcopy((self.pair, self.linked, self.source))
                rows = {"PAIR.build": pair["build"], "LINKED": linked, "SOURCE": source}
                rows[name][field] = wrong_digest
                # Restore the PAIR digest linkage so the role check must reject it.
                digest = sha256(json.dumps(pair, sort_keys=True).encode("utf-8")).hexdigest()
                linked["pair"] = source["pair"] = digest
                with self.assertRaisesRegex(c.ContractError, re.escape(label) + ": mismatch"):
                    actual._bind(measured, digest, pair, linked, source)


if __name__ == "__main__":
    unittest.main()
