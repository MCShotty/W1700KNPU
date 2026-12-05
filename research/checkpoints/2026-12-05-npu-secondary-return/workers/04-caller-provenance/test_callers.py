"""Sparse literal instruction slices only; no caller bodies or firmware inputs."""
import unittest

import callers as v

# Listed entry, exact instruction PC, expected link PC, synthetic word (LE).
_CALLS = (
    (0x8400B0A6, 0x8400B100, 0x8400B104, "ef901fc8"),
    (0x8400B432, 0x8400B4E0, 0x8400B4E4, "ef901f8a"),
    (0x8400B6BA, 0x8400B766, 0x8400B76A, "ef90afe1"),
    (0x8400B7E8, 0x8400B894, 0x8400B898, "ef90cfce"),
    (0x8400BD96, 0x8400BDA2, 0x8400BDA6, "ef80fffd"),
    (0x8400BEA8, 0x8400BEB4, 0x8400BEB8, "ef80dfec"),
)
_REPLACEMENTS = (
    (0x84004D80, 0x84004D86, 0x84080AD4, "6fb057550100"),
    (0x84004D92, 0x84004D96, 0x840D6230, "6f10ed49"),
)
_S2_RECORD = b'''{"manifest":"52d0b81ef8709eec0b7b8990a659ae3c6e0495661ed256e3e5ea199e2daf1f54",
 "hooks":[
 {"site":2214612352,"symbol":"npu_emulation_packet_entry","before":"411117d58fba",
  "after":"6fb057550100","target":2215119572,"rd":0},
 {"site":2214612370,"symbol":"npu_emulation_desc10_packet_guard","before":"97d68fba",
  "after":"6f10ed49","target":2215469616,"rd":0}]}'''


def _local(patch=None):
    windows = {(pc, 4): word for _, pc, _, word in _CALLS}
    windows.update({(pc, end - pc): span for pc, end, _, span in _REPLACEMENTS})
    windows.update(patch or {})
    # A read at a caller entry or a redirect destination would fail lookup.
    return v._check_local(lambda pc, size: bytes.fromhex(windows[pc, size]))


class CallerChecks(unittest.TestCase):
    def test_exact_sites_rd_link_and_span_lengths(self):
        calls, spans = _local()
        self.assertEqual(calls, [
            dict(listed_entry=entry, pc=pc, link_pc=link, target=0x84004D80, rd=1, word_hex=word)
            for entry, pc, link, word in _CALLS
        ])
        self.assertEqual(spans, [
            dict(site=pc, end=end, target=target, after_hex=span, rd=0, link_pc=None)
            for pc, end, target, span in _REPLACEMENTS
        ])

    def test_caller_redirected_away_from_pop(self):
        with self.assertRaisesRegex(ValueError, "caller 0x8400b100 JAL target"):
            _local({(0x8400B100, 4): "ef008000"})  # JAL x1, +8

    def test_wrong_register_even_with_the_right_target(self):
        for word in ("ef921fc8", "6f901fc8"):  # x5 (alternate link), x0 (no link)
            with self.subTest(word=word), self.assertRaisesRegex(ValueError, "rd=x1"):
                _local({(0x8400B100, 4): word})

    def test_wrong_opcode(self):
        with self.assertRaisesRegex(ValueError, "JAL opcode"):
            _local({(0x8400B100, 4): "67800000"})  # JALR, not JAL

    def test_checks_full_first_span_and_requires_second(self):
        for pc, size, word in ((0x84004D80, 6, "6fb057550000"),  # wrong padding
                               (0x84004D92, 4, "97d68fba")):  # historical before
            with self.subTest(pc=pc), self.assertRaisesRegex(ValueError, f"span {pc:#x}"):
                _local({(pc, size): word})

    def test_raw_offset_and_truncation(self):
        raw = bytes.fromhex("0000ef90afe1")
        self.assertEqual(v._slice(raw, 0x84000002, 4), raw[2:])
        for pc in (0x83FFFFFE, 0x84000004):
            with self.subTest(pc=pc), self.assertRaisesRegex(ValueError, "bounds"):
                v._slice(raw, pc, 4)

    def test_manifest_is_exact_and_not_observation_input(self):
        v._check_manifest(_S2_RECORD)
        for bad in (_S2_RECORD.replace(b'"rd":0', b'"rd":false', 1),
                    _S2_RECORD.replace(b'"rd":0', b'"rd":0.0', 1),
                    _S2_RECORD.replace(b'"rd":0', b'"rd":0,"rd":0', 1),
                    _S2_RECORD[:-1] + b',"observed":true}'):
            with self.subTest(record=bad), self.assertRaises(ValueError):
                v._check_manifest(bad)

    def test_no_evidence_upgrade_from_listing_receipt_or_claim(self):
        report = v.historical_report()
        self.assertEqual(report["historical"]["callers"], [
            dict(listed_entry=entry, pc=pc, target=0x84004D80, mnemonic="jal")
            for entry, pc, _, _ in _CALLS
        ])
        self.assertIsNone(report["current"])
        self.assertEqual(report["observed"], {"status": "not_assessed"})
        with self.assertRaisesRegex(ValueError, "raw W26 CODE bytes"):
            v.check_code(report)
        with self.assertRaisesRegex(ValueError, "pinned W26 SHA-256"):
            v.check_code(bytes(0xBEB8), secondary_hooks_json=_S2_RECORD)
        for kwargs in ({"observed": True}, {"expected_sha256": "0" * 64}):
            with self.subTest(kwargs=kwargs), self.assertRaises(TypeError):
                v.check_code(b"", **kwargs)


if __name__ == "__main__":
    unittest.main()
