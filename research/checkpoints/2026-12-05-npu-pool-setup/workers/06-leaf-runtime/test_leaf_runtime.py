"""Synthetic, CPU-only instruction and evidence fixtures; no external files needed."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from dataclasses import replace
import hashlib
import io
import json
import os
import struct
import tempfile
import unittest
from unittest.mock import patch

import leaf_runtime as leaf


BASE = 0x84000000
PUBLIC, REJOIN = 0x84004CCC, 0x84004D0C
ROUTE, C_FN = 0x8405B000, 0x8405B100
EXPECT = ((0x3E901B9C, 28), (0x3E901BA0, 0), (0x3E901BA8, 29), (0x3E901BAC, 0),
          (0x3E901BB8, 19), (0x3E901BBC, 0), (0x3E901BC4, 20), (0x3E901BC8, 0))
OLD_PCS = (0x84004CDE, 0x84004CE0, 0x84004CEE, 0x84004CF0,
           0x84004CFE, 0x84004D00, 0x84004D06, 0x84004D08)
NEW_PCS = tuple(C_FN + i for i in (10, 12, 18, 22, 28, 32, 38, 42))


def h(w):
    return struct.pack("<H", w)


def w(x):
    return struct.pack("<I", x)


def jal(pc, to, rd=0):
    d = (to - pc) % (1 << 21)
    return w(((d >> 20) << 31) | (((d >> 1) & 1023) << 21) | (((d >> 11) & 1) << 20)
             | (((d >> 12) & 255) << 12) | (rd << 7) | 0x6F)


def imm(op, rd, rs, value):
    return w(((value & 0xFFF) << 20) | (rs << 15) | (rd << 7) | op)


def cli(rd, value):
    return h(0x4001 | (rd << 7) | (value << 2))


def address(rd, addr, pc=None):
    delta = addr if pc is None else addr - pc
    upper = (delta + 0x800) & ~0xFFF
    return w((upper & 0xFFFFFFFF) | (rd << 7) | (0x37 if pc is None else 0x17)) + imm(
        0x13, rd, rd, delta - upper)


def sw(src, base, offset, f=2):
    return w(((offset >> 5) << 25) | (src << 20) | (base << 15) | (f << 12) | ((offset & 31) << 7) | 0x23)


def csw(src, base):
    return h(0xC000 | ((base - 8) << 7) | ((src - 8) << 2))


def swsp(src, offset):  # offsets under 32 in this fixture
    return h(0xC002 | (offset << 7) | (src << 2))


def lwsp(rd, offset):
    return h(0x4002 | (rd << 7) | (offset << 2))


def place(image, pc, text):
    pos = pc - BASE
    image[pos:pos + len(text)] = text


def elf32(text, fn_size, route_size):
    """Minimal linked ELF fixture with a real string/symbol table; never a toolchain output."""
    symstr = bytearray(b"\0")
    syms = bytearray(16)
    for name, va, size, info in (("w28_stand_route", ROUTE, route_size, 0x10),
                                  ("w28_descriptors", C_FN, fn_size, 0x12),
                                  ("w28_boot_route", ROUTE + 0x200, 2, 0x10)):
        syms += struct.pack("<IIIBBH", len(symstr), va, size, info, 0, 1)
        symstr += name.encode("ascii") + b"\0"
    shstr = b"\0.text\0.symtab\0.strtab\0.shstrtab\0"
    tx = 0x100
    sym = tx + len(text)
    st = sym + len(syms)
    ss = st + len(symstr)
    sh = (ss + len(shstr) + 3) & ~3
    elf = bytearray(sh + 5 * 40)
    struct.pack_into("<16sHHIIIIIHHHHHH", elf, 0, b"\x7fELF\x01\x01\x01", 2, 243, 1,
                     ROUTE, 52, sh, 1, 52, 32, 1, 40, 5, 4)
    struct.pack_into("<8I", elf, 52, 1, tx, ROUTE, ROUTE, len(text), len(text), 5, 0x100)
    elf[tx:sym], elf[sym:st], elf[st:ss], elf[ss:ss + len(shstr)] = text, syms, symstr, shstr
    for index, (name, fields) in enumerate((
        (b".text", (1, 6, ROUTE, tx, len(text), 0, 0, 2, 0)),
        (b".symtab", (2, 0, 0, sym, len(syms), 3, 1, 4, 16)),
        (b".strtab", (3, 0, 0, st, len(symstr), 0, 0, 1, 0)),
        (b".shstrtab", (3, 0, 0, ss, len(shstr), 0, 0, 1, 0)),
    ), 1):
        struct.pack_into("<10I", elf, sh + index * 40, shstr.index(name), *fields)
    return bytes(elf)


def fixture(edits=(), native_edits=(), fn_size=None, sized_route=False):
    a0, a2, a4, a6 = (EXPECT[i][0] for i in (0, 2, 4, 6))
    # Behavioral stand-in for s2: the first address pair deliberately uses LUI,
    # not the historical AUIPC. Same PC layout, no real CODE file in the fixture.
    native = (address(12, a0) + cli(11, 28) + address(13, a2, 0x84004CD6)
              + csw(11, 12) + sw(0, 12, 4) + cli(12, 29) + address(14, a4, 0x84004CE6)
              + csw(12, 13) + sw(0, 13, 4) + cli(13, 19) + address(15, a6, 0x84004CF6)
              + csw(13, 14) + sw(0, 14, 4) + cli(14, 20) + csw(14, 15) + sw(0, 15, 4) + h(0x8082))
    route = (imm(0x13, 2, 2, -16) + swsp(1, 12) + swsp(10, 8)
             + w(0x97) + imm(0x67, 1, 1, C_FN - (ROUTE + 8))  # auipc ra; jalr ra,ra
             + lwsp(10, 8) + lwsp(1, 12) + imm(0x13, 2, 2, 16)
             + cli(11, 28) + cli(12, 29) + cli(13, 19) + cli(14, 20) + address(15, a6)
             + jal(ROUTE + 40, REJOIN))
    compiled = (address(10, a0) + cli(11, 28) + csw(11, 10) + sw(0, 10, 4)
                + cli(11, 29) + sw(11, 10, 12) + sw(0, 10, 16)
                + cli(11, 19) + sw(11, 10, 28) + sw(0, 10, 32)
                + cli(11, 20) + sw(11, 10, 40) + sw(0, 10, 44) + h(0x8082))
    parent = bytearray(0x5B900)
    place(parent, PUBLIC, native)
    for pc, data in native_edits:
        place(parent, pc, data)
    child = parent[:]
    for pc, data in ((PUBLIC, jal(PUBLIC, ROUTE)), (ROUTE, route), (C_FN, compiled), *edits):
        place(child, pc, data)
    symbols = elf32(child[0x5B000:0x5B800], len(compiled) if fn_size is None else fn_size,
                    len(route) if sized_route else 0)
    return leaf.Inputs(bytes(parent), bytes(child), symbols)


def replay(inputs=None, **kwargs):
    return leaf._record(fixture() if inputs is None else inputs, pinned=False, **kwargs)


def prefix_hash(fill, size, count):
    image = bytearray(bytes((fill,)) * size)
    for addr, value in EXPECT[:count]:
        pos = addr - 0x3E900000
        image[pos:pos + 4] = value.to_bytes(4, "little")
    return hashlib.sha256(image).hexdigest()


class LeafRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.images = fixture()
        cls.size = 0x10000
        cls.evidence = replay(cls.images, sram_bytes=cls.size)

    def test_full_fills_guards_order_and_store_pcs(self):
        self.assertEqual(self.evidence["layout"]["excluded_inline"], [0x84004E76, 0x84004F4A])
        self.assertEqual(self.evidence["layout"]["w28_descriptors"], [C_FN, C_FN + 48])
        self.assertEqual([case["fill"] for case in self.evidence["cases"]], [0xA5, 0x5A])
        for case in self.evidence["cases"]:
            fill = case["fill"]
            for kind, pcs in (("native", OLD_PCS), ("compiled", NEW_PCS)):
                full = case[kind]["full"]
                self.assertEqual([(x["address"], x["value"]) for x in full["stores"]], list(EXPECT))
                self.assertEqual([x["width"] for x in full["stores"]], [4] * 8)
                self.assertEqual([x["pc"] for x in full["stores"]], list(pcs))
                self.assertEqual(full["before"]["sha256"], prefix_hash(fill, self.size, 0))
                self.assertEqual(full["after"]["sha256"], prefix_hash(fill, self.size, 8))
                self.assertEqual(full["before"]["guards"], [bytes([fill] * 16).hex()] * 2)
                self.assertEqual(full["before"]["guards"], full["after"]["guards"])
                self.assertEqual(full["before"]["words"], [fill * 0x01010101] * 8)
                self.assertEqual(full["after"]["words"], [value for _, value in EXPECT])

    def test_real_nested_call_rejoin_and_retired_caller_continuation(self):
        case = self.evidence["cases"][0]
        native, child = case["native"]["full"], case["compiled"]["full"]
        link = 0x83FFF004
        self.assertEqual(child["entry"], native["entry"])
        self.assertEqual(child["entry"]["pc"], PUBLIC)
        regs = child["entry"]["gpr"]
        self.assertEqual(regs[1], link)
        self.assertEqual(regs[2] % 16, 0)
        self.assertEqual(child["descriptor_call"], {"from": ROUTE + 12, "to": C_FN, "link": ROUTE + 16})
        self.assertEqual(child["descriptor_return"], {"from": C_FN + 46, "to": ROUTE + 16})
        self.assertIsNone(native["descriptor_call"])
        self.assertEqual(child["native_rejoin"], native["native_rejoin"])
        self.assertEqual(child["native_rejoin"]["pc"], REJOIN)
        self.assertEqual(child["native_rejoin"]["gpr"], regs[:11] + [28, 29, 19, 20, 0x3E901BC4] + regs[16:])
        self.assertEqual(child["caller_resumed"], {"pc": link, "ra": link, "sp": regs[2]})
        self.assertEqual(child["end"]["pc"], link + 4)
        self.assertEqual(child["end"]["gpr"][5], regs[5] + 1)

    def test_every_cut_has_exact_prefix_and_unretired_next_store(self):
        for case in self.evidence["cases"]:
            for kind, counts in (("native", (6, 7, 11, 12, 16, 17, 19, 20)),
                                 ("compiled", (10, 11, 13, 14, 16, 17, 19, 20))):
                cohort = case[kind]
                full = cohort["full"]["stores"]
                self.assertEqual(len(cohort["cuts"]), 8)
                for i, cut in enumerate(cohort["cuts"]):
                    with self.subTest(fill=case["fill"], kind=kind, cut=i):
                        self.assertEqual(cut["cut_before"], i)
                        self.assertEqual(cut["stores"], full[:i])
                        self.assertEqual(cut["pending"], full[i])
                        self.assertEqual(cut["end"]["pc"], full[i]["pc"])
                        self.assertEqual(cut["end"]["retired"], counts[i])
                        self.assertEqual(cut["before"], cohort["full"]["before"])
                        self.assertEqual(cut["after"]["sha256"], prefix_hash(case["fill"], self.size, i))
                        self.assertEqual(cut["before"]["guards"], cut["after"]["guards"])
                        self.assertIsNone(cut["native_rejoin"])
                        self.assertIsNone(cut["caller_resumed"])

    def test_bad_word_order_width_value_and_guard_write(self):
        for pos, insn in ((NEW_PCS[1], sw(0, 10, 12)), (NEW_PCS[1], sw(0, 10, 4, f=1)),
                          (NEW_PCS[1], sw(11, 10, 4)), (NEW_PCS[1], sw(0, 10, 48))):
            with self.subTest(pc=pos, instruction=insn.hex()):
                with self.assertRaisesRegex(leaf.LeafError, "unexpected SRAM store"):
                    replay(fixture(edits=((pos, insn),)))

    def test_correct_value_but_wrong_store_origin_fails(self):
        early = address(10, EXPECT[0][0]) + cli(11, 28) + csw(11, 10)
        with self.assertRaisesRegex(leaf.LeafError, "outside compiled descriptors"):
            replay(fixture(edits=((ROUTE, early),)))
        with self.assertRaisesRegex(leaf.LeafError, "historical native store PC"):
            replay(fixture(native_edits=((OLD_PCS[0], h(1)), (OLD_PCS[1], sw(11, 12, 0)))))

    def test_elf_bounds_and_exact_code_are_required(self):
        with self.assertRaisesRegex(leaf.LeafError, "descriptors"):
            replay(fixture(fn_size=44))  # half of the last SW is outside the claimed extent
        changed = bytearray(self.images.child)
        place(changed, C_FN + 8, cli(11, 19))
        with self.assertRaisesRegex(leaf.LeafError, "ELF/CODE bytes disagree"):
            replay(replace(self.images, child=bytes(changed)))
        self.assertEqual(replay(fixture(sized_route=True))["layout"]["w28_stand_route"], [ROUTE, ROUTE + 44])

    def test_builder_is_not_executed_and_gap_is_preserved(self):
        with self.assertRaisesRegex(leaf.LeafError, "cannot transfer"):
            replay(fixture(edits=((ROUTE, jal(ROUTE, 0x84004E76)),)))
        with self.assertRaisesRegex(leaf.LeafError, "outside W28 slots"):
            replay(fixture(edits=((0x84004D0E, h(1)),)))

    def test_a0_and_original_link_cannot_be_substituted(self):
        with self.assertRaisesRegex(leaf.LeafError, "register disagreement"):
            replay(fixture(edits=((ROUTE + 16, h(1)),)))
        with self.assertRaisesRegex(leaf.LeafError, "original guest caller"):
            replay(fixture(edits=((ROUTE + 18, h(1)),)))
        with self.assertRaisesRegex(leaf.LeafError, "cannot transfer"):
            replay(fixture(edits=((ROUTE + 40, jal(ROUTE + 40, 0x83FFF004)),)))

    def test_evidence_must_match_independent_replay_including_types(self):
        doc = leaf._parse_evidence(json.dumps(self.evidence).encode())
        leaf._compare(doc, replay(self.images, sram_bytes=self.size))
        for key in ("scope", "cut", "type", "pc", "guard"):
            with self.subTest(field=key):
                fake = deepcopy(doc)
                compiled = fake["cases"][0]["compiled"]
                if key == "scope":
                    fake["scope"] = "inline-cold-builder"
                elif key == "cut":
                    compiled["cuts"][3]["end"]["retired"] += 1
                elif key == "type":
                    compiled["full"]["stores"][1]["value"] = False
                elif key == "pc":
                    compiled["full"]["stores"][0]["pc"] = OLD_PCS[0]
                else:
                    compiled["full"]["after"]["guards"][0] = "00" * 16
                with self.assertRaisesRegex(leaf.LeafError, "evidence .* mismatch"):
                    leaf._compare(fake, doc)
        with self.assertRaisesRegex(leaf.LeafError, "duplicate"):
            leaf._parse_evidence(b'{"scope":"standalone","scope":"inline"}')

    def test_fills_and_selected_input_checked(self):
        for fills in ((0, 42), (42, 42), (42,)):
            with self.assertRaisesRegex(leaf.LeafError, "distinct nonzero"):
                replay(self.images, fills=fills)
        with self.assertRaisesRegex(leaf.LeafError, "selected CODE"):
            replay(replace(self.images, selected=self.images.parent))
        selected = replay(replace(self.images, selected=self.images.child), fills=(1, 255))
        self.assertEqual(selected["inputs"]["selected_sha256"], selected["inputs"]["child_sha256"])
        self.assertEqual([case["fill"] for case in selected["cases"]], [1, 255])

    def test_actual_entry_requires_real_anchored_files(self):
        with patch.dict(os.environ, {}, clear=True), redirect_stderr(io.StringIO()) as err:
            self.assertNotEqual(leaf.main(["record"]), 0)
            self.assertIn("W28_PARENT_CODE", err.getvalue())
        with tempfile.TemporaryDirectory() as temp:
            env = {}
            for key, data in (("W28_PARENT_CODE", self.images.parent), ("W28_CHILD_CODE", self.images.child),
                              ("W28_ELF", self.images.elf)):
                env[key] = os.path.join(temp, key)
                with open(env[key], "wb") as f:
                    f.write(data)
            with patch.dict(os.environ, env, clear=True), redirect_stderr(io.StringIO()) as err, \
                    redirect_stdout(io.StringIO()) as out:
                self.assertNotEqual(leaf.main(["record"]), 0)
                self.assertIn("W27 direct parent", err.getvalue())
                self.assertEqual(out.getvalue(), "")
        with self.assertRaisesRegex(leaf.LeafError, "W27 direct parent"):
            leaf.verify_evidence(self.evidence, self.images, self.size)


if __name__ == "__main__":
    unittest.main()
