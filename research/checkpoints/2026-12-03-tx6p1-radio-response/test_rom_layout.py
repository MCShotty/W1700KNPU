import hashlib
import unittest

from rom_layout import inspect_patch


HEADER_SIZE = 96
RECORD_SIZE = 64
HW_SW_VER = 0x89ABCDEF
PATCH_VER = 0x01234567


def make_blob(regions=(), payload=b"", *, count=None):
    # Nonzero ignored fields, including build_date, checksum, and reserved words.
    blob = bytearray(b"\xa5" * HEADER_SIZE)

    def put_u32(offset, value):
        blob[offset:offset + 4] = value.to_bytes(4, "big")

    put_u32(20, HW_SW_VER)
    put_u32(24, PATCH_VER)
    put_u32(32, 0x0B1C2D3E)  # Descriptor patch_ver is not the reported version.
    put_u32(44, len(regions) if count is None else count)
    for region in regions:
        start = len(blob)
        blob.extend(b"\xd6" * RECORD_SIZE)
        for i, value in enumerate(region):
            put_u32(start + 4 * i, value)
    blob.extend(payload)
    return bytes(blob)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class InspectPatchTests(unittest.TestCase):
    def test_zero_regions(self):
        for tail in (b"", b"unused\x00\xff"):
            with self.subTest(tail=tail):
                blob = make_blob(payload=tail)
                self.assertEqual(inspect_patch(blob), {
                    "bytes": len(blob),
                    "sha256": sha256(blob),
                    "hw_sw_ver": HW_SW_VER,
                    "patch_ver": PATCH_VER,
                    "n_region": 0,
                    "regions": [],
                })

    def test_big_endian_fields_and_consumed_bytes(self):
        base = HEADER_SIZE + 2 * RECORD_SIZE
        blob = make_blob((
            (0xF1E20002, base + 1, 1, 0xDEADBEEF, 4, 0x0102F0FE, 0xF0E0D0C0),
            (2, base + 3, 0xFF000012, 0xFEDCBA98, 4, 0xABCDEF01, 3),
        ), b"\x80foo\x00Z\xe7")
        # The consumed slices overlap; the second ends exactly at EOF.
        self.assertEqual(inspect_patch(blob), {
            "bytes": len(blob),
            "sha256": sha256(blob),
            "hw_sw_ver": HW_SW_VER,
            "patch_ver": PATCH_VER,
            "n_region": 2,
            "regions": [{
                "index": 0,
                "type": 0xF1E20002,
                "offset": base + 1,
                "declared_size": 1,
                "target": 0xDEADBEEF,
                "length": 4,
                "key_info": 0x0102F0FE,
                "align_len": 0xF0E0D0C0,
                "sha256": sha256(b"foo\x00"),
            }, {
                "index": 1,
                "type": 2,
                "offset": base + 3,
                "declared_size": 0xFF000012,
                "target": 0xFEDCBA98,
                "length": 4,
                "key_info": 0xABCDEF01,
                "align_len": 3,
                "sha256": sha256(b"o\x00Z\xe7"),
            }],
        })

    def test_zero_length_at_eof(self):
        end = HEADER_SIZE + RECORD_SIZE
        blob = make_blob(((2, end, 0xFFFFFFFF, 0, 0, 0, 17),))
        self.assertEqual(inspect_patch(blob)["regions"], [{
            "index": 0,
            "type": 2,
            "offset": end,
            "declared_size": 0xFFFFFFFF,
            "target": 0,
            "length": 0,
            "key_info": 0,
            "align_len": 17,
            "sha256": sha256(b""),
        }])

    def test_header_and_table_offsets_are_allowed(self):
        blob = make_blob(((2, 20, 0, 0, 8, 0, 0),
                          (2, HEADER_SIZE, 0, 0, 4, 0, 0)))
        digests = [region["sha256"] for region in inspect_patch(blob)["regions"]]
        self.assertEqual(digests, [
            sha256(b"\x89\xab\xcd\xef\x01\x23\x45\x67"),
            sha256(b"\x00\x00\x00\x02"),
        ])

    def test_truncated_header_and_table(self):
        region = (2, 0, 0, 0, 0, 0, 0)
        invalid = (
            b"",
            make_blob()[:-1],
            make_blob(count=1),
            make_blob((region,))[:-1],
            make_blob((region,), count=2),
            make_blob(count=0xFFFFFFFF),
        )
        for i, blob in enumerate(invalid):
            with self.subTest(case=i), self.assertRaises(ValueError):
                inspect_patch(blob)

    def test_region_out_of_bounds(self):
        start = HEADER_SIZE + RECORD_SIZE
        end = start + 2
        for offset, length in ((end + 1, 0), (end, 1), (end - 1, 2),
                               (0xFFFFFFFF, 0), (start, 0xFFFFFFFF)):
            with self.subTest(offset=offset, length=length):
                blob = make_blob(((2, offset, 0, 0, length, 0, 0),), b"AB")
                with self.assertRaises(ValueError):
                    inspect_patch(blob)

    def test_low_sixteen_type_bits_must_be_two_in_every_region(self):
        for section_type in (0, 0x00020000, 0x12340003, 0x00000102):
            with self.subTest(section_type=section_type):
                blob = make_blob(((2, 0, 0, 0, 0, 0, 0),
                                  (section_type, 0, 0, 0, 0, 0, 0)))
                with self.assertRaises(ValueError):
                    inspect_patch(blob)


if __name__ == "__main__":
    unittest.main()
