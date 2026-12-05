"""Run with python -m unittest -v test_actual and the ACTUAL.md mounts."""

import json
import unittest

import actual


class ActualTXcheck(unittest.TestCase):
    def test_read_only_capture(self):
        result = actual.check()
        self.assertEqual((result["api"], result["serial"]), (32, 3))
        self.assertEqual(result["delay_argument"], {"parent": 100, "child": 100})
        json.dumps(result, allow_nan=False)

    def test_bus_return_delay_and_linux_reply_order(self):
        # A pure control of the same window comparison used by check().
        token = "ab" * 32
        frame = {"api": 32, "serial": 3, "flags": 7}
        guest = {"resident-store": [0x8400E320, token],
                 "reply-store": [0x840447BE, 4, 7], "mailbox-return": [7]}
        ordered = [
            ["submit", 32, 3],
            ["store", 0x8400E320, token],
            ["guest-reply", 32, 0x840447BE],
            ["mailbox-return", 32, 7],
            ["wait", 0x8400420A, 100],
            ["builder-read", 0x84004F16, token],
            ["reply", 32, 3],
        ]
        self.assertEqual(actual._check_tx_window(ordered, frame, guest, "control"), 100)
        for before, after in ((2, 3), (3, 4), (4, 5), (5, 6)):
            with self.subTest(swapped=(ordered[before][0], ordered[after][0])):
                swapped = ordered.copy()
                swapped[before], swapped[after] = swapped[after], swapped[before]
                with self.assertRaisesRegex(actual.CheckError, ordered[before][0]):
                    actual._check_tx_window(swapped, frame, guest, "control")
        wrong_token = ordered.copy()
        wrong_token[5] = ["builder-read", 0x84004F16, "cd" * 32]
        with self.assertRaisesRegex(actual.CheckError, "builder-read"):
            actual._check_tx_window(wrong_token, frame, guest, "control")


if __name__ == "__main__":
    unittest.main()
