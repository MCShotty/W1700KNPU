"""Required local-capture integration test and a pure return-contract control."""

import unittest

from actual import VerificationError, _check_return_cuts, check


class ActualTests(unittest.TestCase):
    def test_local_capture(self):
        self.assertEqual(check(), {"requests": 12, "paired_cuts": 30,
                                   "c_reads": {"parent": 0, "child": 6}})

    def test_return_contract_control(self):
        # Only the pure ABI predicate: no trace, request or file is synthesized.
        caller, native, sp = 0x84044AB0, 0x8400FBAA, 0x84010000

        def vector(ra, stack, a0=0):
            words = [0] * 32
            words[1], words[2], words[10] = ra, stack, a0
            return words

        cuts = {
            "wrapper": vector(caller, sp),
            "implementation": vector(native, sp - 16),
            "implementation-link": vector(native, sp - 16),
            "wrapper-ret": vector(caller, sp, 1),
            "binding-link": vector(caller, sp, 1),
        }
        _check_return_cuts(cuts, caller, native, sp, "control")
        cuts["implementation-link"][1] = native - 2  # the wrong halfword link
        with self.assertRaisesRegex(VerificationError, "implementation-link: exact RA/SP"):
            _check_return_cuts(cuts, caller, native, sp, "control")
        cuts["implementation-link"][1] = native
        # Agreeing return cuts are insufficient if both have the wrong result.
        cuts["wrapper-ret"][10] = cuts["binding-link"][10] = 0
        with self.assertRaisesRegex(VerificationError, "handled a0"):
            _check_return_cuts(cuts, caller, native, sp, "control")


if __name__ == "__main__":
    unittest.main()
