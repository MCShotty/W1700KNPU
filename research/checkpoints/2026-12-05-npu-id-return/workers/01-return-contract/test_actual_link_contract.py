"""Adapter tests with in-memory files; the host files are opt-in."""

from contextlib import ExitStack
from hashlib import sha256
import json
import os
import unittest
from unittest.mock import patch

import actual_link_contract as adapter
import test_w25_contract as fixtures
import w25_contract as w


def _check_layout(test, report):
    test.assertEqual(report["sections"], [
        {"name": ".return_hook", "pc": 0x84004BAA, "bytes": 4},
        {"name": ".return_select", "pc": 0x84058C00, "bytes": 24},
        {"name": ".return_text", "pc": 0x84058C18, "bytes": 78},
    ])
    test.assertEqual(report["acquire"], {
        "pc": 0x84004BA6, "rd": 1, "target": 0x840064B4, "link": 0x84004BAA,
    })
    test.assertEqual(report["detour"], {
        "pc": 0x84004BAA, "bytes": 4, "original_word": 0x7EC1D683, "rd": 0, "target": 0x84058C00,
    })
    test.assertEqual(report["a0_zero"], {
        "entry": 0x84058C04, "call_pc": 0x84058C08, "call_form": "jal", "rd": 1,
        "body_symbol": "w25_put_owned", "target": 0x84058C18, "link": 0x84058C0C,
        "continuation_pc": 0x84058C0C, "epilogue": 0x84004C04,
    })
    test.assertEqual(report["other_static_only"], {
        "entry": 0x84058C10, "replay_word": 0x7EC1D683, "jump_pc": 0x84058C14, "rd": 0, "rejoin": 0x84004BAE,
    })
    test.assertEqual(report["release_tail"], {"pc": 0x84004C12, "rd": 0, "target": 0x8400651C})
    coverage = report["coverage"]
    test.assertEqual(coverage["overlay_bytes"], 106)
    test.assertEqual(coverage["unchanged_outside_overlay"], report["code_extent"]["bytes"] - 106)


class SyntheticAdapterTests(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.Fixture("jal")
        # Match the layout, not the W25 C implementation or the published pins.
        body = bytes.fromhex("13000000") * 18 + fixtures.BODY
        parts = [
            (".return_hook", w.PATCH, fixture.detour),
            (".return_select", w.WINDOW, bytes(fixture.gate)),
            (".return_text", fixture.body_pc, body),
        ]
        with patch.multiple(fixtures, BODY=body, SYMBOL="w25_put_owned"):
            elf = fixtures._elf(parts, fixture.body_pc)
        child = fixture.parent[:]
        for _, pc, data in parts:
            fixtures._put(child, pc, data)
        self.blobs = {"parent_code": bytes(fixture.parent), "child_code": bytes(child), "elf": elf}
        self.pins = {key: (var, sha256(self.blobs[key]).hexdigest()) for key, (var, _) in adapter._FILES.items()}
        sections = tuple((name, pc, len(data), sha256(data).hexdigest()) for name, pc, data in parts)
        env = {var: key for key, (var, _) in self.pins.items()}
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.dict(os.environ, env))
        stack.enter_context(patch.multiple(adapter, _FILES=self.pins, _SECTIONS=sections))
        stack.enter_context(patch.object(adapter.Path, "is_file", return_value=True))
        stack.enter_context(patch.object(adapter.Path, "read_bytes", lambda path: self.blobs[path.name]))

    def test_synthetic_files_produce_json_ready_attestation(self):
        report = adapter.actual_inputs()
        _check_layout(self, report)
        self.assertEqual(report["code_extent"], {"pc": fixtures.BASE, "bytes": len(self.blobs["parent_code"])})
        self.assertEqual(report["coverage"]["elf_bytes"], len(self.blobs["elf"]))
        self.assertEqual(json.loads(json.dumps(report)), report)

    def test_each_whole_file_pin_is_required(self):
        for key, (var, _) in self.pins.items():
            with self.subTest(file=var), patch.dict(self.blobs, {key: self.blobs[key] + b"\0"}):
                with self.assertRaisesRegex(w.ContractError, f"{var}: SHA-256 pin mismatch"):
                    adapter.actual_inputs()

    def test_section_pin_is_checked_even_when_whole_files_match(self):
        sections = adapter._SECTIONS
        wrong_text = sections[-1][:3] + ("0" * 64,)
        with patch.object(adapter, "_SECTIONS", sections[:-1] + (wrong_text,)):
            with self.assertRaisesRegex(w.ContractError, r"\.return_text: section SHA-256 pin mismatch"):
                adapter.actual_inputs()

    def test_repinned_child_still_checks_code_past_the_overlay(self):
        key = "child_code"
        child = self.blobs[key]
        bad = child[:-1] + bytes([child[-1] ^ 1])
        pin = (self.pins[key][0], sha256(bad).hexdigest())
        with patch.dict(self.blobs, {key: bad}), patch.dict(self.pins, {key: pin}):
            with self.assertRaisesRegex(w.ContractError, "undeclared trailing CODE change"):
                adapter.actual_inputs()


@unittest.skipUnless(os.environ.get("W25_ACTUAL") == "1", "set W25_ACTUAL=1 in the offline host sandbox")
class ActualLinkTests(unittest.TestCase):
    def test_receipt_pinned_link_and_native_continuations(self):
        _check_layout(self, adapter.actual_inputs())


if __name__ == "__main__":
    unittest.main()
