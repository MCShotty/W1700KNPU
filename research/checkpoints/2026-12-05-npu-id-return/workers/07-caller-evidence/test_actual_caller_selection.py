"""Instruction/receipt schema fixtures plus opt-in checks of the real local CODE."""

import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import actual_caller_selection as a
import w25_callers as w


def le(word, width=4):
    return word.to_bytes(width, "little")


def jal(pc, target, rd):
    off = (target - pc) & 0x1fffff
    return le(0x6f | rd << 7 | (off & 0xff000) | (off & 0x100000) << 11
              | (off & 0x800) << 9 | (off & 0x7fe) << 20)


def cj(pc, target):
    off = (target - pc) & 0xfff
    return le(0xa001 | (off & 0x800) << 1 | (off & 0x10) << 7 | (off & 0x300) << 1
              | (off & 0x400) >> 2 | (off & 0x40) << 1 | (off & 0x80) >> 1
              | (off & 0xe) << 2 | (off & 0x20) >> 3, 2)


def bne(pc, target):
    off = (target - pc) & 0x1fff
    return le(0x63 | 1 << 12 | 10 << 15 | 9 << 20 | (off & 0x1000) << 19
              | (off & 0x7e0) << 20 | (off & 0x1e) << 7 | (off & 0x800) >> 4)


def pair(pc, target, rd=1):
    hi = (target - pc + 0x800) >> 12
    lo = target - pc - (hi << 12)
    return le((hi & 0xfffff) << 12 | 0x97), le((lo & 0xfff) << 20 | 1 << 15 | rd << 7 | 0x67)


class DecodeTests(unittest.TestCase):
    def test_jal_links_and_compressed_width(self):
        pc = 0x8400b342  # intentionally halfword, not word, aligned
        for rd, kind in ((0, "jump"), (1, "call"), (5, "non-abi-link")):
            with self.subTest(rd=rd):
                i = a.decode(jal(pc, w.PUT, rd), pc, pc)
                self.assertEqual((i.kind, i.width, i.target, i.rd, i.link),
                                 (kind, 4, w.PUT, rd, pc + 4 if rd else None))
        for word, form, rd in ((0xbffd, "c.j", 0), (0x3ffd, "c.jal", 1)):
            i = a.decode(le(word, 2), pc, pc)
            self.assertEqual((i.form, i.width, i.target, i.rd, i.link),
                             (form, 2, pc - 2, rd, pc + 2 if rd else None))
        self.assertEqual(a.decode(le(0x2001, 2), 0xfffffffe, 0xfffffffe).link, 0)

    def test_indirect_target_is_not_guessed_and_jalr_clears_bit_zero(self):
        pc = w.RETURN_CONSUMER
        setup = a.decode(le(0x317), pc, pc)  # auipc x6,0
        actual = a.decode(le(0xffd30067), pc + 4, pc + 4)  # jalr x0,-3(x6)
        wrong = a.decode(le(0xffd380e7), pc + 4, pc + 4)  # jalr x1,-3(x7)
        self.assertEqual((actual.kind, actual.target, actual.link), ("indirect", None, None))
        self.assertEqual(a._resolve((setup,), wrong), wrong)
        self.assertEqual((wrong.target, wrong.link), (None, pc + 8))
        resolved = a._resolve((setup,), actual)
        self.assertEqual((resolved.width, resolved.rd, resolved.target, resolved.link), (4, 0, pc - 4, None))
        c_link = a.decode(le(0x9302, 2), pc, pc)  # c.jalr x6
        self.assertEqual((c_link.form, c_link.rd, c_link.target, c_link.link), ("c.jalr", 1, None, pc + 2))

    def test_bad_length_alignment_and_unknowns(self):
        p = w.RX
        for code, pc in ((bytes.fromhex("6f00"), p), (bytes.fromhex("1f0000000000"), p), (b"\x00" * 5, p + 1)):
            with self.subTest(code=code, pc=pc), self.assertRaises(w.EvidenceError):
                a.decode(code, pc, p)
        for word, width in ((0, 2), (0x1067, 4), (0x73, 4)):
            self.assertEqual(a.decode(le(word, width), p, p).kind, "unknown")

    def test_genuine_consumer_redirect_does_not_turn_retained_slots_into_coverage(self):
        p, end = w.NATIVE_SCOPES["s3"]
        code = bytearray(end - a.BASE)
        for raw, width, target in ((jal(p, w.DISPATCH, 0), 4, w.DISPATCH), (le(0xbffd, 2), 2, p - 2)):
            with self.subTest(width=width):
                code[p - a.BASE:p - a.BASE + width] = raw
                for site in (0x8400b308, 0x8400b342):
                    code[site - a.BASE:site - a.BASE + 4] = jal(site, w.PUT, 1)
                route = a._entry(code, p)
                self.assertEqual(route["route"], "redirect")
                self.assertEqual((route["edge"]["width"], route["edge"]["rd"], route["edge"]["target"], route["edge"]["link"]),
                                 (width, 0, hex(target), None))
                self.assertEqual(list(a._native_slots(code, "s3", route).values()),
                                 [dict(bytes_match=True, local_cfg="entry-redirects-out-of-scope")] * 2)
        code[p - a.BASE:p - a.BASE + 10] = bytes.fromhex("5971 97978fba 9387c78c")
        route = a._entry(code, p)
        self.assertEqual(route["route"], "original-prefix")
        self.assertEqual(route["first"]["imm"], -0x70)
        self.assertEqual({s["local_cfg"] for s in a._native_slots(code, "s3", route).values()}, {"unknown"})


class CompiledCallerTests(unittest.TestCase):
    def rows(self, *, compare_to=0x54fd, omit_setup=False, put_rd=1):
        # Pure synthetic caller bytes: -1 in a saved register, two linked
        # helpers, skip cleanup on inequality, ordinary return.
        p = w.BODY
        words = (le(compare_to, 2), *pair(p + 2, 0x84057400), bne(p + 10, p + (18 if omit_setup else 22)),
                 *pair(p + 14, w.PUT, put_rd), le(0x8082, 2))
        rows = {}
        for raw in words:
            rows[p] = a.decode(raw, p, p)
            p += len(raw)
        return rows

    def test_true_link_and_a_conditional_cleanup_path(self):
        entry = w.BODY
        rows = self.rows()
        preds = a._predecessors(rows, a._walk(rows, entry)[0])
        setup, put = a._linked_call(rows, preds, entry + 18, w.PUT)
        _, forward = a._linked_call(rows, preds, entry + 6, 0x84057400)
        self.assertEqual((setup.pc, put.pc, put.width, put.rd, put.link, put.target),
                         (entry + 14, entry + 18, 4, 1, entry + 22, w.PUT))
        result = a._conditional(rows, entry, put, forward)
        self.assertIs(result["path_to_call"], True)
        self.assertIs(result["return_path_bypassing_call"], True)
        self.assertEqual(result["branch"]["arm_to_put"], "fallthrough")
        self.assertEqual(result["put_arm_predicate"], "forward result == -1")
        self.assertEqual(a._conditional(self.rows(compare_to=0x4485), entry, put, forward)["put_arm_predicate"], "unknown")

    def test_no_link_or_jump_past_setup_is_not_a_verified_call(self):
        p = w.BODY
        for bad in (dict(omit_setup=True), dict(put_rd=0)):
            rows = self.rows(**bad)
            preds = a._predecessors(rows, a._walk(rows, p)[0])
            with self.subTest(bad=bad), self.assertRaises(w.EvidenceError):
                a._linked_call(rows, preds, p + 18, w.PUT)

    def test_actual_reads_are_explicit_and_wrong_receipt_pair_fails_closed(self):
        with patch.dict(os.environ, {}, clear=True), self.assertRaisesRegex(w.EvidenceError, "W25_SELECTED_CODE"):
            a.actual_inputs()
        with self.assertRaises(w.EvidenceError):
            a._runtime({"pair": "unrelated"}, "expected", {})


@unittest.skipUnless(os.environ.get("W25_ACTUAL") == "1", "requires the host's local pinned CODE and receipts")
class ActualFileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = a.actual_inputs()

    def test_w24_compiled_link_routes_and_separate_normal_public_receipt(self):
        r = self.report
        self.assertEqual(r["verified_code_images"], 3)
        json.dumps(r)
        info = r["w24_c"]
        self.assertEqual(tuple(info["put"][k] for k in ("pc", "form", "width", "rd", "target", "link")),
                         ("0x8405893e", "jalr", 4, 1, "0x84004b96", "0x84058942"))
        self.assertEqual(info["address_setup"]["pc"], "0x8405893a")
        self.assertIs(info["conditional"]["path_to_call"], True)
        self.assertIs(info["conditional"]["return_path_bypassing_call"], True)
        self.assertIn("w25", info["identical_outer_bytes_in"])
        for key in ("w24", "w25"):
            edge = r["images"][key]["outer_rx"]["edge"]
            self.assertEqual((edge["pc"], edge["width"], edge["rd"], edge["target"], edge["link"]),
                             ("0x84009da4", 4, 0, "0x84058800", None))
        hook = r["images"]["w25"]["post_acquire"]
        self.assertEqual((hook["pc"], hook["width"], hook["rd"], hook["target"], hook["link"]),
                         ("0x84004baa", 4, 0, "0x84058c00", None))
        self.assertIs(r["w25_public_prefix_matches_w24"], True)
        self.assertEqual((r["runtime"]["normal_put_pairs"], r["runtime"]["continuation"], r["runtime"]["via_listed_sites"]),
                         (24, "0x46510008", False))

    def test_original_slots_and_actual_first_consumer_instruction(self):
        images = self.report["images"]
        self.assertIs(images["selected"]["original_slots"]["0x84009f6c"]["bytes_match"], True)
        p, end = w.NATIVE_SCOPES["s3"]
        for key, (env, _) in a._IMAGES.items():
            with self.subTest(image=key):
                code = Path(os.environ[env]).read_bytes()
                at = p - a.BASE
                route = images[key]["return_consumer"]
                n = 4 if code[at] & 3 == 3 else 2
                self.assertEqual((route["first"]["pc"], route["first"]["width"], route["first"]["bits"]),
                                 (hex(p), n, code[at:at + n][::-1].hex()))
                slots = images[key]["original_slots"]
                for pc in (0x84009f6c, 0x8400b308, 0x8400b342):
                    self.assertEqual(slots[hex(pc)]["bytes_match"] is True,
                                     code[pc - a.BASE:pc - a.BASE + 4] == jal(pc, w.PUT, 1))
                if route["route"] == "redirect":
                    e = route["edge"]
                    src, dst = int(e["pc"], 16), int(e["target"], 16)
                    self.assertEqual((e["rd"], e["link"]), (0, None))
                    raw = code[src - a.BASE:src - a.BASE + e["width"]]
                    if e["form"] in ("jal", "c.j"):
                        self.assertEqual(raw, jal(src, dst, 0) if e["width"] == 4 else cj(src, dst))
                    else:
                        self.assertIn("setup", route)
                    if not p <= dst < end:
                        for pc in (0x8400b308, 0x8400b342):
                            self.assertEqual(slots[hex(pc)]["local_cfg"], "entry-redirects-out-of-scope")
        self.assertEqual(images["w24"]["return_consumer"], images["w25"]["return_consumer"])


if __name__ == "__main__":
    unittest.main()
