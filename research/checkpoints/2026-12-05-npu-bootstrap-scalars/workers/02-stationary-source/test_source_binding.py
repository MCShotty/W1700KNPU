"""Regress the distinct whole-file identities of the W30 original-form ELFs."""

import unittest

import actual


_CANONICAL_SHA = "bdeb87d193426c080f2a3f3a0df257ba59547401888b59b51242b420965af80b"
_INDEPENDENT_SHA = "14dd1b003bc5a0cafe07debc87a0edce849b53e9e502efcfbf0fcb4d0571a6f4"


class SourceBindingTests(unittest.TestCase):
    def test_bound_original_form_elf_identities(self):
        root = actual._input_path(None, "W30_HERE")
        source, _ = actual._report(root, "SOURCE.json")
        pair, _ = actual._report(root, "PAIR.json")
        # check() hashes the mounted files and compares both original bodies to W29.
        digests = actual.check()["elf_sha256"]

        with self.subTest(elf="W30_STOCK_ELF"):
            self.assertEqual(digests["stock"], _CANONICAL_SHA)
            self.assertEqual(digests["stock"], source["reference_elf"])
            self.assertEqual(digests["stock"], pair["build"]["reference_elf"])
        with self.subTest(elf="W30_REFERENCE_ELF"):
            self.assertEqual(digests["reference"], _INDEPENDENT_SHA)
            self.assertEqual(digests["reference"], source["independent_elf"])
        self.assertNotEqual(digests["stock"], digests["reference"])


if __name__ == "__main__":
    unittest.main()
