"""Run the actual evidence check and small controls without sending any traffic."""

from hashlib import sha256
import unittest

import actual


class ActualDeliveryTest(unittest.TestCase):
    def test_actual_w29_packets(self):
        self.assertEqual(actual.check(), {
            "scope": "offline-software-content-only",
            "checked": {"parent": 6, "child": 6},
            "api_order": [18, 32, 8, 23, 7, 12],
            "reply_flags": 7,
            "physical_binding": "not-established",
        })


class PureControls(unittest.TestCase):
    def test_individually_matching_hashes_do_not_hide_changed_snapshot(self):
        before, changed = b"control A", b"control B"
        digest = sha256(before).hexdigest()
        frame = {"request": digest, "reply": digest}
        guest = dict(frame, snapshot=digest)
        actual._check_join((before, before, before), frame, guest, "control")
        guest["snapshot"] = sha256(changed).hexdigest()
        with self.assertRaisesRegex(actual.EvidenceError, "provider/local/reply bytes differ"):
            actual._check_join((before, changed, before), frame, guest, "control")

    def test_byte_read_rejects_digest_of_neighboring_bytes(self):
        tail = b"\x21\x43\x65\x87"
        buffer = b"prefix::" + tail
        load = dict(pc=24, offset=8, width=1, value_sha256=sha256(b"\x21").hexdigest())
        actual._check_load(buffer, [load], 1, "control load")
        word = dict(load, width=4, value_sha256=sha256(tail).hexdigest())
        actual._check_load(buffer, [word], 4, "control load")
        with self.assertRaisesRegex(actual.EvidenceError, "value_sha256 mismatch"):
            actual._check_load(buffer, [dict(word, width=1)], 1, "control load")


if __name__ == "__main__":
    unittest.main()
