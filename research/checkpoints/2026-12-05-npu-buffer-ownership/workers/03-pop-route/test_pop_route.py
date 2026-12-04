import json
import os
from hashlib import sha256
from pathlib import Path
import unittest

import pop_route as v


PARENT_ENV = ("W22_PARENT", "W22_PARENT_DATA", "W22_PARENT_ELF", "W22_SELECTED_MANIFEST")
CHILD_ENV = ("W22_CHILD", "W22_CHILD_RAW_DATA", "W22_CHILD_ELF")


def load_group(names, *, required=False):
    missing = [key for key in names if not os.environ.get(key)]
    if len(missing) == len(names) and not required:
        raise unittest.SkipTest("local inputs not supplied: " + ", ".join(names))
    if missing:
        raise AssertionError("incomplete local input group; missing " + ", ".join(missing))
    return tuple(Path(os.environ[key]).read_bytes() for key in names)


def mutate(blob, offset):
    altered = bytearray(blob)
    altered[offset] ^= 1
    return bytes(altered)


def redigest(data, code):
    return data[:v.DIGEST_LO] + sha256(code).digest() + data[v.DIGEST_HI:]


def put(code, pc, word, size):
    off = pc - v.BASE
    code[off:off + size] = word.to_bytes(size, "little")


def lui(rd, value):
    return value | rd << 7 | 0x37


def addi(rd, src, imm):
    return (imm & 4095) << 20 | src << 15 | rd << 7 | 0x13


def cjreg(reg, link=False):
    return 4 << 13 | int(link) << 12 | reg << 7 | 2


class Synthetic(unittest.TestCase):
    """Generated fixtures exercise internals; no real pins are mocked or overridden."""

    def setUp(self):
        raw = bytearray(v.CODE_SIZE)
        end = v.SETUP + v.SETUP_SIZE
        for pc in range(v.SETUP, end, 2):
            put(raw, pc, 1, 2)  # C.NOP
        put(raw, v.SETUP, addi(v.SP, v.SP, -16), 4)
        put(raw, v.SETUP + 4, 6 << 13 | 3 << 9 | v.S9 << 2 | 2, 2)  # C.SWSP s9,12(sp)
        self.s2_init = v.SETUP + 6
        put(raw, self.s2_init, lui(v.S2, v.S2_BASE), 4)
        self.getter_addi = v.SETUP + 10
        put(raw, self.getter_addi, addi(5, v.S2, 512), 4)
        put(raw, self.getter_addi + 4, cjreg(5, True), 2)
        put(raw, v.SITE, addi(v.S9, v.S2, -1002), 4)
        put(raw, v.CALL, cjreg(v.S9, True), 2)
        put(raw, v.RETURN, addi(5, v.S2, -1804), 4)
        put(raw, v.RETURN + 4, cjreg(5, True), 2)
        self.restore = end - 8
        put(raw, self.restore, 2 << 13 | v.S9 << 7 | 3 << 4 | 2, 2)  # C.LWSP s9,12(sp)
        put(raw, end - 6, addi(v.SP, v.SP, 16), 4)
        put(raw, end - 2, cjreg(v.RA), 2)
        self.parent = bytes(raw)
        self.data = redigest(bytes([17]) * v.DATA_SIZE, self.parent)
        self.body = b"toy-body"
        self.extent = v.SETUP, v.SETUP_SIZE
        put(raw, v.SITE, lui(v.S9, v.BODY_PAGE), 4)
        at = v.BODY_PAGE - v.BASE
        raw[at:at + len(self.body)] = self.body
        self.child = bytes(raw)

    def compare(self, child=None, *, data=None, page=v.BODY_PAGE, spans=(), body=None):
        candidate = self.child if child is None else child
        v._compare_images(self.parent, self.data, spans, candidate,
                          redigest(self.data, candidate) if data is None else data,
                          self.body if body is None else body, page)

    def test_route_registers_and_continuation(self):
        old = v._setup_route(self.parent, self.extent)
        new = v._setup_route(self.child, self.extent, replacement=True)
        self.assertEqual(old["s2_definitions"], (self.s2_init,))
        self.assertEqual(old["s2_uses"]["general_getter"]["addi_pc"], self.getter_addi)
        self.assertEqual(old["s2_uses"]["logging"]["addi_pc"], v.RETURN)
        self.assertEqual(old["s2_uses"], new["s2_uses"])
        self.assertEqual(old["s9_restores"], [self.restore])
        self.assertEqual((old["target"], new["target"]), (v.NATIVE_POP, v.BODY_PAGE))
        self.assertEqual((new["link_register"], new["call_width"], new["continuation"]), (1, 2, v.RETURN))
        self.compare()

    def test_route_rejects_clobbers_and_wrong_call_shape(self):
        for tag, pc, word, size, error in (
            ("extra-s9-def", v.SITE + 4, addi(v.S9, v.S9, 0), 4, "sole non-restore"),
            ("wrong-s2", self.s2_init, lui(v.S2, v.S2_BASE + v.PAGE_SIZE), 4, "incoming startup s2"),
            ("wrong-getter", self.getter_addi, addi(5, v.S2, 516), 4, "general_getter"),
            ("wrong-logger", v.RETURN, addi(5, v.S2, -1800), 4, "logging"),
            ("not-a-call", v.CALL, cjreg(v.S9), 2, "C.JALR"),
        ):
            with self.subTest(tag=tag):
                raw = bytearray(self.parent)
                put(raw, pc, word, size)
                with self.assertRaisesRegex(v.VerificationError, error):
                    v._setup_route(bytes(raw), self.extent)

    def test_s9_definition_must_reach_the_call_on_both_branch_edges(self):
        raw = bytearray(self.parent)
        # BNE a0,zero,+8: a path skips SITE, the fall-through defines s9.
        put(raw, v.SITE - 4, 10 << 15 | 1 << 12 | 4 << 8 | 0x63, 4)
        with self.assertRaisesRegex(v.VerificationError, "does not receive the selected s9"):
            v._setup_route(bytes(raw), self.extent)

    def test_checks_entire_page_against_both_manifest_lists_and_bytes(self):
        page, end = v.BODY_PAGE, v.BODY_PAGE + v.PAGE_SIZE
        adjacent = ((page - 8, page), (end, end + 8))
        self.compare(spans=adjacent)
        for key in ("sections", "occupied"):
            with self.subTest(list=key):
                obj = {"sections": [], "memory_layout": {"occupied": []}}
                rows = obj["sections"] if key == "sections" else obj["memory_layout"]["occupied"]
                rows.append({"start": end - 2, "end": end})  # outside the body but inside the page
                with self.assertRaisesRegex(v.VerificationError, "selected manifest"):
                    self.compare(spans=v._reservations(json.dumps(obj).encode()))
        self.parent = mutate(self.parent, end - 1 - v.BASE)
        with self.assertRaisesRegex(v.VerificationError, "not all zero"):
            self.compare()

    def test_misplaced_body_even_if_new_page_is_empty_and_redigested(self):
        other = v.BODY_PAGE + v.PAGE_SIZE
        misplaced = bytearray(self.parent)
        put(misplaced, v.SITE, lui(v.S9, other), 4)
        off = other - v.BASE
        misplaced[off:off + len(self.body)] = self.body
        with self.assertRaisesRegex(v.VerificationError, "noncanonical body page"):
            self.compare(bytes(misplaced), page=other)
        put(misplaced, v.SITE, lui(v.S9, v.BODY_PAGE), 4)
        with self.assertRaisesRegex(v.VerificationError, "differs from independently supplied body"):
            self.compare(bytes(misplaced))
        with self.assertRaisesRegex(v.VerificationError, "page-aligned"):
            self.compare(page=v.BODY_PAGE + 2)
        with self.assertRaisesRegex(v.VerificationError, "outside raw CODE"):
            self.compare(page=v.BASE - v.PAGE_SIZE)

    def test_complement_digest_and_shape_refusals(self):
        for pc in (v.CALL, v.RETURN, v.RUNTIME_CALL, v.GATE_CALL, v.BODY_PAGE + len(self.body),
                   v.BASE, v.BASE + v.CODE_SIZE - 1):
            with self.subTest(address=hex(pc)), self.assertRaisesRegex(v.VerificationError, "CODE: unexpected byte"):
                self.compare(mutate(self.child, pc - v.BASE))
        with self.assertRaisesRegex(v.VerificationError, "wrong raw DATA CODE digest"):
            self.compare(data=self.data)
        correct = redigest(self.data, self.child)
        for off in (0, v.DIGEST_LO - 1, v.DIGEST_HI, v.DATA_SIZE - 1):
            with self.subTest(offset=off), self.assertRaisesRegex(v.VerificationError, "raw DATA: unexpected byte"):
                self.compare(data=mutate(correct, off))
        with self.assertRaisesRegex(v.VerificationError, "candidate CODE size"):
            self.compare(self.child[:-1])
        with self.assertRaisesRegex(v.VerificationError, "candidate raw DATA size"):
            self.compare(data=correct[:-1])
        for wrong in (b"", b"x", bytes(v.PAGE_SIZE + 2)):
            with self.assertRaisesRegex(v.VerificationError, "supplied body size"):
                self.compare(body=wrong)


class ActualW20(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = load_group(PARENT_ENV)

    def test_pinned_raw_vs_link_and_independent_decode(self):
        report = v.verify_parent(*self.inputs)
        route = report["startup"]
        self.assertEqual(report["empty_page"], [0x84057000, 0x84058000])
        self.assertEqual(set(report["raw_elf_sections"]),
                         {".checked_base", ".checked_slots", ".rx_startup", ".cold_prefix", ".cold_leaf"})
        self.assertEqual((route["s2"], route["s9_init_pc"], route["s9_init_form"], route["s9_immediate"]),
                         (0x84005000, 0x84055BF2, "addi", -1002))
        self.assertTrue(route["s2_definitions"] and route["s9_restores"])
        for key, imm, target in (("general_getter", 512, 0x84005200), ("logging", -1804, 0x840048F4)):
            use = route["s2_uses"][key]
            self.assertEqual((use["immediate"], use["target"]), (imm, target))
        self.assertEqual((route["call_pc"], route["call_width"], route["continuation"], route["target"]),
                         (0x84055C32, 2, 0x84055C34, 0x84004C16))
        self.assertEqual(report["runtime_call"], dict(pc=0x84009E74, target=0x84004C16, continuation=0x84009E78))

    def test_occupied_headers_page_refused_by_real_selected_manifest(self):
        v.verify_parent(*self.inputs)  # pins before inspecting any of these inputs
        code, _, _, manifest = self.inputs
        with self.assertRaisesRegex(v.VerificationError, r"0x84056000 overlaps selected manifest"):
            v._vacant_page(code, v._reservations(manifest), 0x84056000)
        self.assertTrue(any(v._at(code, 0x84056000, v.PAGE_SIZE)))

    def test_real_input_pins_are_not_replaceable(self):
        for pos, label in enumerate(("W20 CODE", "W20 raw DATA", "W20 ELF", "selected manifest")):
            altered = list(self.inputs)
            altered[pos] = mutate(altered[pos], 0)
            with self.subTest(input=label), self.assertRaisesRegex(v.VerificationError, label + ": SHA-256 mismatch"):
                v.verify_parent(*altered)


class ActualW22(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.child, cls.data, cls.elf = load_group(CHILD_ENV)
        cls.parent = load_group(PARENT_ENV, required=True)
        cls.receipt = v.verify_w22(*cls.parent, cls.child, cls.data, cls.elf)
        cls.body, _ = v._linked_w22(cls.elf)  # independent .id_pop, NOT child CODE slice

    def compare(self, code=None, data=None, body=None, *, page=v.BODY_PAGE):
        code = self.child if code is None else code
        return v.compare_candidate(*self.parent, code, redigest(self.data, code) if data is None else data,
                                   self.body if body is None else body, body_addr=page)

    def test_actual_pair_uses_both_linked_sections_and_stays_startup_only(self):
        report = self.receipt  # pins + .pop_target and .id_pop RAW/link assertions in verify_w22
        self.assertEqual(report["candidate_code_sha256"],
                         "e9ca8ede0b929cd86617392c7fcecf0fddebf25596352abc0682759168069d54")
        self.assertEqual(report["candidate_data_sha256"],
                         "136cc1902a30ada20774778e4c531d61b9e9e6c33ab117f4ef15545da9232325")
        self.assertEqual(report["candidate_elf_sha256"],
                         "0fb3a4144f98008a981c4b6b31e4d3751a63494c0badb812c6e251983bfca85d")
        self.assertEqual(report["allowed_code_spans"], [[0x84055BF2, 0x84055BF6], [0x84057000, 0x84057090]])
        self.assertEqual(report["allowed_raw_data_span"], [25664, 25696])
        startup = report["startup"]
        self.assertEqual((startup["s9_init_form"], startup["target"], startup["call_pc"], startup["continuation"]),
                         ("lui", 0x84057000, 0x84055C32, 0x84055C34))
        self.assertEqual(startup["s2_uses"], report["parent"]["startup"]["s2_uses"])
        self.assertTrue(report["all_other_bytes_equal"])

    def test_all_receipt_redigested_refusals_and_protected_paths(self):
        # These hit the structural comparator, NOT the known child CODE hash.
        for tag, pc in (
            ("lookup", 0x84055CE6), ("original-pop", v.NATIVE_POP), ("native-pop-body", 0x84004C40),
            ("runtime-caller", v.RUNTIME_CALL), ("runtime-other-code", v.RUNTIME),
            ("gate", v.GATE_CALL), ("gate-entry", v.GATE_ENTRY), ("hook", 0x8400E336),
            ("header-component", v.HEADER_PAGE), ("target", v.SITE + 3),
            ("unchanged-jalr", v.CALL), ("continuation", v.RETURN),
            ("new-body", v.BODY_PAGE), ("after-body", v.BODY_PAGE + v.BODY_SIZE),
            ("page-tail", v.BODY_PAGE + v.PAGE_SIZE - 1),
            ("checked-allocator", v.GETTER), ("checked-base", 0x8400B92E),
            ("checked-slots", 0x8400BAB4), ("stats-route", 0x8400A39A),
            ("prefix", 0x84055610), ("unrelated-end-of-code", v.BASE + v.CODE_SIZE - 1),
        ):
            error = {"target": "selector must be", "new-body": "differs from independently supplied body"}
            with self.subTest(tag=tag), self.assertRaisesRegex(v.VerificationError, error.get(tag, "CODE: unexpected byte")):
                self.compare(mutate(self.child, pc - v.BASE))

    def test_real_wrong_pages_and_copied_or_mismatched_body(self):
        with self.assertRaisesRegex(v.VerificationError, r"0x84056000 overlaps selected manifest"):
            self.compare(page=0x84056000)
        with self.assertRaisesRegex(v.VerificationError, "page-aligned"):
            self.compare(page=v.BODY_PAGE + 2)
        with self.assertRaisesRegex(v.VerificationError, "supplied body: SHA-256 mismatch"):
            self.compare(body=v._at(self.parent[0], v.NATIVE_POP, v.BODY_SIZE))
        corrupt = mutate(self.child, v.BODY_PAGE - v.BASE)
        with self.assertRaisesRegex(v.VerificationError, "differs from independently supplied body"):
            self.compare(corrupt)
        with self.assertRaisesRegex(v.VerificationError, "supplied body: SHA-256 mismatch"):
            self.compare(corrupt, body=v._at(corrupt, v.BODY_PAGE, v.BODY_SIZE))
        with self.assertRaisesRegex(v.VerificationError, "supplied body: SHA-256 mismatch"):
            self.compare(body=mutate(self.body, 0))

    def test_mixed_raw_data_and_tampered_child_elf(self):
        with self.assertRaisesRegex(v.VerificationError, "wrong raw DATA CODE digest"):
            self.compare(data=self.parent[1])
        with self.assertRaisesRegex(v.VerificationError, "wrong raw DATA CODE digest"):
            self.compare(self.parent[0], data=self.data)
        with self.assertRaisesRegex(v.VerificationError, "raw DATA: unexpected byte"):
            self.compare(data=mutate(self.data, v.DIGEST_HI))
        for pos, label in enumerate(("W22 CODE", "W22 raw DATA", "W22 ELF")):
            items = [self.child, self.data, self.elf]
            items[pos] = mutate(items[pos], 0)
            with self.subTest(input=label), self.assertRaisesRegex(v.VerificationError, label + ": SHA-256 mismatch"):
                v.verify_w22(*self.parent, *items)


if __name__ == "__main__":
    unittest.main()
