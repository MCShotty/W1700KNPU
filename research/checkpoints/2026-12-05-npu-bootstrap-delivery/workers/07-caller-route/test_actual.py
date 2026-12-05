"""Required local integration test and a pure TXcheck transfer control."""
import unittest

from actual import EvidenceError, _RV32, _txcheck_transfer, check


class ActualRouteTest(unittest.TestCase):
    def test_actual_w28_w29(self):
        result = check()
        self.assertEqual(result["dispatch"], ["0x84044aae", "0x84044ab0"])
        self.assertEqual(result["setter_links"], {
            "band0": "0x8400ff94", "txcheck": "0x8400fbaa", "pkt": "0x8400fec8",
            "txpkt": "0x8400fb38", "ba": "0x8400feb6", "force": "0x8400ff18",
        })
        self.assertEqual(result["packed_gpr_cuts"], 2 * 6 * 5)

    def test_txcheck_tail_keeps_outer_link(self):
        # A tiny in-memory instruction sequence: outer JAL, nested JAL, no-link tail.
        code = (bytes.fromhex("22 85 ef 00 e0 00") + bytes(10) + bytes.fromhex(
            "13 01 01 ff  23 26 11 00  ef 00 80 01  83 20 c1 00  13 01 01 01  6f 00 c0 01"
        ))

        def links(data):
            return _txcheck_transfer(_RV32(data, 0x1000), 0x1002, (0x1010, 24),
                                     0x1030, 0x1040, "control")

        self.assertEqual(links(code), (0x1006, 0x101C, 0x1024))
        # Same tail target, but the new rd would replace the real setter-return link.
        with self.assertRaisesRegex(EvidenceError, "no-link tail"):
            links(code[:-4] + b"\xef" + code[-3:])
        # The old direct call would have the same outer link, but is not the W29 path.
        with self.assertRaisesRegex(EvidenceError, "wrapper -> route"):
            links(code[:2] + bytes.fromhex("ef 00 e0 03") + code[6:])


if __name__ == "__main__":
    unittest.main()
