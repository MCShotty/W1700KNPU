"""Standard-library fixtures, plus the opt-in check of the actual local inputs."""

import hashlib
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import actual_reference as actual
from test_w25_stationary import _change, _shape

_ENTRY = 0x84004B96
_HOOK_OFF = 0x14
_JUMP = 0x0565406F  # jal x0 with delta +0x54056


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _elf(text, vma=_ENTRY):
    # Synthetic section container with a null section and unnamed AX PROGBITS.
    hdr = struct.pack("<16sHHIIIIIHHHHHH", b"\x7fELF\x01\x01\x01", 2, 243, 1,
                      _ENTRY, 0, 52 + len(text), 0, 52, 0, 0, 40, 2, 0)
    shdr = struct.pack("<10I", 0, 1, 6, vma, 52, len(text), 0, 0, 2, 0)
    return hdr + text + bytes(40) + shdr


def _fixture_pins(inputs):
    return patch.multiple(actual, _PARENT_SHA256=_sha(inputs["parent"]),
                          _CHILD_SHA256=_sha(inputs["child"]))


def _assert_summary(test, row):
    expected = dict(address=_ENTRY, bytes=128, instructions=42, retained_bytes=124,
                    changed_instruction=0x84004BAA, changed_width=4, changed_words=1,
                    hook_target=0x84058C00, hook_link=None,
                    reference_elf_matches_w24=True, physical=False)
    test.assertEqual({key: row[key] for key in expected}, expected)


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.native = _shape()  # Only boundary/operand evidence; not native code.
        self.revised = _change(self.native, _HOOK_OFF, 4, _JUMP)
        # Include an earlier decoy for the original LHU marker.
        self.prefix = bytes(24) + bytes.fromhex("83d6c17e") + bytes(4)
        elf = _elf(self.native)
        self.inputs = dict(parent=self._image(self.native), child=self._image(self.revised),
                           elf=elf, receipt=dict(address=_ENTRY, bytes=128,
                           changed_instruction=0x84004BAA, retained_bytes=124, physical=False,
                           pair=actual._PAIR_SHA256, original=_sha(self.native),
                           candidate=_sha(self.revised), elf=_sha(elf)))

    def _image(self, window):
        return self.prefix + window + b"suffix"

    def _check(self, *, repin=False, **changes):
        args = dict(self.inputs, **changes)
        with _fixture_pins(args if repin else self.inputs):
            return actual._check(**args)

    def test_actual_inputs_adapter_with_synthetic_local_files(self):
        with TemporaryDirectory() as tmp:
            here = Path(tmp)
            env = {"W25_HERE": str(here)}
            for var, kind in (("W25_PARENT_CODE", "parent"), ("W25_CHILD_CODE", "child"),
                              ("W25_REFERENCE_ELF", "elf")):
                path = here / kind
                path.write_bytes(self.inputs[kind])
                env[var] = str(path)
            (here / "REFERENCE.json").write_text(json.dumps(self.inputs["receipt"]), encoding="utf-8")
            with patch.dict(os.environ, env, clear=True), _fixture_pins(self.inputs):
                row = actual.actual_inputs()
        _assert_summary(self, row)
        self.assertEqual(row["file_offset"], len(self.prefix))
        self.assertEqual(json.loads(json.dumps(row)), row)

    def test_pins_cover_bytes_outside_put(self):
        for key, name in (("parent", "W24"), ("child", "W25")):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, name + " whole CODE SHA-256"):
                self._check(**{key: b"!" + self.inputs[key][1:]})
        with self.assertRaisesRegex(ValueError, "ELF SHA-256"):
            self._check(elf=self.inputs["elf"] + b"\x00")

    def test_reference_vma_extent_and_exact_content(self):
        changed = _change(self.native, 0x1E, 4, 0x00168713)
        for elf, message in ((_elf(self.native, _ENTRY + 2), "put VMA"),
                             (_elf(self.native)[:-1], "section table"),
                             (_elf(changed), "0x84004bb5: byte mismatch")):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                self._check(elf=elf, receipt=dict(self.inputs["receipt"], elf=_sha(elf)))

    def test_redigested_child_still_requires_one_exact_no_link_jump(self):
        for window, message in (
            (_change(self.revised, 0x1E, 4, 0x00168713), "outside the word"),
            (_change(self.revised, _HOOK_OFF, 4, _JUMP | 0x80), "jal zero"),
            (_change(self.revised, _HOOK_OFF, 4, 0x0585406F), "jal zero"),
            (_change(self.revised, _HOOK_OFF, 4, 0x00010001), "jal zero"),
            (self.native, "jal zero"),
        ):
            with self.subTest(window_word=window[_HOOK_OFF:_HOOK_OFF + 4].hex(), message=message):
                with self.assertRaisesRegex(ValueError, message):
                    self._check(repin=True, child=self._image(window),
                                receipt=dict(self.inputs["receipt"], candidate=_sha(window)))

    def test_receipt_checks_and_ambiguous_mapping(self):
        for key, bad in (("changed_instruction", _ENTRY), ("retained_bytes", 125),
                         ("pair", "0" * 64), ("original", "0" * 64), ("candidate", "0" * 64)):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, key):
                self._check(receipt=dict(self.inputs["receipt"], **{key: bad}))
        with self.assertRaisesRegex(ValueError, "need one W24 put window"):
            self._check(repin=True, parent=self.inputs["parent"] + self.native,
                        child=self.inputs["child"] + self.revised)


@unittest.skipUnless(os.environ.get("W25_ACTUAL") == "1", "set W25_ACTUAL=1 in the offline host")
class ActualReferenceTests(unittest.TestCase):
    def test_pinned_host_files(self):
        _assert_summary(self, actual.actual_inputs())


if __name__ == "__main__":
    unittest.main()