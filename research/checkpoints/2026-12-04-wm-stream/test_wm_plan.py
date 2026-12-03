import unittest
from hashlib import sha256

from wm_plan import inspect_image


def _record(length, *, target=1, feature=0):
    return (
        b"\xd1" * 16
        + target.to_bytes(4, "little")
        + length.to_bytes(4, "little")
        + bytes([feature])
        + b"\xd2" * 15
    )


def _trailer(count):
    return b"\xa6\x03" + bytes([count]) + b"\xb7" * 33


def _digest(data):
    return sha256(data).hexdigest()


class InspectImageTests(unittest.TestCase):
    def test_metadata_for_two_regions_with_gap_and_chunk_tails(self):
        first_full = bytes(range(256)) * 16
        first_tail = b"\x00\xfeA"
        second_full = b"\xa5\x5a" * 2048
        second_tail = b"\xff"
        first = first_full + first_tail
        second = second_full + second_tail
        gap = b"\x99\x00gap\xff"
        blob = (
            first + second + gap
            + _record(len(first), target=0x12345678, feature=0xE7)
            + _record(len(second), target=0x89ABCDEF, feature=0)
            + _trailer(2)
        )
        self.assertEqual(
            inspect_image(blob),
            {
                "file_sha256": _digest(blob),
                "region_count": 2,
                "payload_bytes": 8196,
                "gap_bytes": 6,
                "regions": [
                    {
                        "index": 0,
                        "offset": 0,
                        "target": 0x12345678,
                        "length": 4099,
                        "feature": 0xE7,
                        "sha256": _digest(first),
                        "chunks": [
                            [4096, _digest(first_full)],
                            [3, _digest(first_tail)],
                        ],
                    },
                    {
                        "index": 1,
                        "offset": 4099,
                        "target": 0x89ABCDEF,
                        "length": 4097,
                        "feature": 0,
                        "sha256": _digest(second),
                        "chunks": [
                            [4096, _digest(second_full)],
                            [1, _digest(second_tail)],
                        ],
                    },
                ],
            },
        )

    def test_exact_chunk_and_no_gap(self):
        payload = b"\xc1" * 4096
        blob = payload + _record(4096, target=0, feature=255) + _trailer(1)
        result = inspect_image(blob)
        self.assertEqual(result["gap_bytes"], 0)
        self.assertEqual(result["payload_bytes"], 4096)
        region = result["regions"][0]
        self.assertEqual(region["target"], 0)
        self.assertEqual(region["feature"], 255)
        self.assertEqual(region["chunks"], [[4096, _digest(payload)]])

    def test_rejects_invalid_layouts(self):
        cases = {
            "empty file": b"",
            "short trailer": _trailer(1)[:-1],
            "zero count": b"x" + _record(1) + _trailer(0),
            "truncated record": _record(1)[:-1] + _trailer(1),
            "missing record": b"x" + _record(1) + _trailer(2),
            "zero length": b"xy" + _record(1) + _record(0) + _trailer(2),
            "payload into table": b"abc" + _record(4) + _trailer(1),
            "cumulative payload into table": b"abc" + _record(2) * 2 + _trailer(2),
            "payload past file end": b"x" + _record(0xFFFFFFFF) + _trailer(1),
        }
        for case, blob in cases.items():
            with self.subTest(case=case), self.assertRaises(ValueError):
                inspect_image(blob)
