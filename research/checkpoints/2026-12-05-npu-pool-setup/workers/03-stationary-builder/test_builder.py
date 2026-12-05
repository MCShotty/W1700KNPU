"""Synthetic byte fixtures only; no target, toolchain, or external packages."""

import hashlib
from pathlib import Path
from struct import pack
import tempfile
import unittest
from unittest.mock import patch

import builder as b


# Independent literal hook words for the fixture. W26 targets are from s1/s4;
# the W28 route addresses and payload below are synthetic, not observed values.
FILLS = (
    (0x84004ed2, 0x84059000, 0x84004ede, "6f40e512"),
    (0x84004ef6, 0x840590a0, 0x84004f02, "6f40a51a"),
    (0x84004f1e, 0x84059140, 0x84004f28, "6f402522"),
)
SETUP = (
    ("w28_boot_route",        0x84004e78, 0x8405b020, 0x84004ec6, "6f60851a"),
    ("w28_small_ptr_route",   0x84004eca, 0x8405b120, 0x84004ece, "6f606525"),
    ("w28_small_clear_route", 0x84004ee4, 0x8405b220, 0x84004eec, "6f60c533"),
    ("w28_regular_ptr_route", 0x84004eee, 0x8405b320, 0x84004ef2, "6f602543"),
    ("w28_finish_route",      0x84004f34, 0x8405b420, 0x84004f44, "6f60c54e"),
)
TARGETS = {name: target for name, _, target, _, _ in SETUP}


def edit(data, offset, replacement):
    return data[:offset] + replacement + data[offset + len(replacement):]


def span_fixture():
    parent = b.ORIGINAL
    for pc, _, _, word in FILLS:
        parent = edit(parent, pc - b.START, bytes.fromhex(word))
    child = parent
    for _, pc, _, _, word in SETUP:
        child = edit(child, pc - b.START, bytes.fromhex(word))
    return parent, child


def elf_fixture(text, targets):
    # Null section, executable payload, strings and a static symbol table.
    strings, symbols = b"\0", bytes(16)
    for name, pc in targets.items():
        extent = 0 if name == "w28_boot_route" else 4
        symbols += pack("<IIIBBH", len(strings), pc, extent, 0x10 if extent == 0 else 0x12, 0, 1)
        strings += name.encode("ascii") + b"\0"
    str_off = 52 + len(text)
    pad = bytes(-(str_off + len(strings)) % 4)
    sym_off = str_off + len(strings) + len(pad)
    sh_off = sym_off + len(symbols)
    ident = b"\x7fELF\x01\x01\x01" + bytes(9)
    header = pack("<16sHHIIIIIHHHHHH", ident, 2, 243, 1, 0, 0, sh_off, 1, 52, 0, 0, 40, 4, 0)
    return (header + text + strings + pad + symbols + bytes(40)
            + pack("<10I", 0, 1, 6, b.WINDOW[0], 52, len(text), 0, 0, 2, 0)
            + pack("<10I", 0, 3, 0, 0, str_off, len(strings), 0, 0, 1, 0)
            + pack("<10I", 0, 2, 0, 0, sym_off, len(symbols), 2, 1, 4, 16))


def image_fixture(targets=TARGETS):
    parent, child = span_fixture()
    image = bytes(b.WINDOW[1] - b.CODE_BASE + 8)
    text = b"\x01\x00" * 1024  # placeholder c.nops; no code is executed
    return (edit(image, b.START - b.CODE_BASE, parent),
            edit(edit(image, b.START - b.CODE_BASE, child), b.WINDOW[0] - b.CODE_BASE, text),
            elf_fixture(text, targets))


class StationarySpanTests(unittest.TestCase):
    def setUp(self):
        self.parent, self.child = span_fixture()

    def verify(self):
        return b.verify_spans(self.parent, self.child, TARGETS)

    def test_original_boundaries_calls_wait_and_ret(self):
        report = self.verify()
        self.assertEqual(report["span"], ["0x84004e76", "0x84004f4a"])
        self.assertEqual((report["bytes"], report["boundaries"]), (212, 69))
        widths = [y - x for x, y in zip(b.BOUNDARIES, b.BOUNDARIES[1:] + (b.END,))]
        self.assertEqual((widths.count(2), widths.count(4)), (32, 37))
        self.assertEqual(report["getters"], [
            {"opcode": "c.jal", "pc": "0x84004ec8", "target": "0x84005200", "ra": "0x84004eca"},
            {"opcode": "c.jal", "pc": "0x84004eec", "target": "0x84005200", "ra": "0x84004eee"},
            {"opcode": "c.jal", "pc": "0x84004f2a", "target": "0x84005200", "ra": "0x84004f2c"},
        ])
        self.assertEqual(report["wait"], {
            "slot": "0x3e90469c", "delay_arg": 100,
            "delay": {"opcode": "jal ra", "pc": "0x84004f12", "target": "0x8400420a", "ra": "0x84004f16"},
            "retry_pc": "0x84004f0e", "nonzero_pc": "0x84004f1a",
        })
        self.assertEqual(report["return"], {"opcode": "c.jr ra", "pc": "0x84004f48"})
        for pc, raw in [(0x84004ec8, "252e"), (0x84004eec, "112e"), (0x84004f2a, "d92c"),
                        (0x84004f12, "eff08faf"), (0x84004f48, "8280")]:
            with self.subTest(pc=hex(pc)):
                off, word = pc - b.START, bytes.fromhex(raw)
                for span in (b.ORIGINAL, self.parent, self.child):
                    self.assertEqual(span[off:off + len(word)], word)

    def test_redirects_and_roles_of_retained_tails(self):
        report = self.verify()
        self.assertEqual(report["native_reachable"], {"original": 69, "W27": 61, "W28": 36})
        rows = {int(row["site"], 16): row for row in report["redirects"]}
        self.assertEqual(len(rows), 8)
        for pc, target, join, _ in FILLS + tuple(row[1:] for row in SETUP):
            with self.subTest(pc=hex(pc)):
                self.assertEqual((int(rows[pc]["target"], 16), int(rows[pc]["rejoin"], 16)), (target, join))
                tail = rows[pc]["retained_unreachable"]
                if pc + 4 == join:
                    self.assertIsNone(tail)
                else:
                    self.assertEqual(tail["span"], [hex(pc + 4), hex(join)])
                    off, end = pc + 4 - b.START, join - b.START
                    self.assertEqual(self.child[off:end], b.ORIGINAL[off:end])
        self.assertIn("ra save", rows[0x84004e78]["retained_unreachable"]["role"])
        self.assertIn("gp+0x7d8", rows[0x84004ee4]["retained_unreachable"]["role"])
        self.assertIn("halfword clears", rows[0x84004f34]["retained_unreachable"]["role"])

    def test_compare_every_byte_even_in_dead_fragments(self):
        for side, span in enumerate((self.parent, self.child)):
            for i, value in enumerate(span):
                with self.subTest(side=side, address=hex(b.START + i)):
                    pair = [self.parent, self.child]
                    pair[side] = edit(span, i, bytes([value ^ 0x80]))
                    with self.assertRaisesRegex(b.VerificationError, hex(b.START + i)):
                        b.verify_spans(*pair, TARGETS)
        # A pairwise diff alone would miss identical drift in an old loop tail.
        off = 0x84004ed6 - b.START
        with self.assertRaisesRegex(b.VerificationError, "0x84004ed6"):
            b.verify_spans(edit(self.parent, off, b"\x89"), edit(self.child, off, b"\x89"), TARGETS)

    def test_decode_rejects_width_change_and_truncation(self):
        off = 0x84004e78 - b.START
        with self.assertRaisesRegex(b.VerificationError, "boundary mismatch at 0x84004e78"):
            b.verify_spans(self.parent, edit(self.child, off, b"\x01\x00\x01\x00"), TARGETS)
        with self.assertRaisesRegex(b.VerificationError, "212 bytes"):
            b.verify_spans(self.parent[:-1], self.child, TARGETS)

    def test_valid_jal_wrong_target_or_link(self):
        off = 0x84004e78 - b.START
        # First word lands at the small-pointer route; second links to ra.
        for wrong in ("6f60852a", "ef60851a"):
            with self.subTest(word=wrong), self.assertRaisesRegex(b.VerificationError, "0x84004e7[8b]"):
                b.verify_spans(self.parent, edit(self.child, off, bytes.fromhex(wrong)), TARGETS)

    def test_route_addresses_must_be_distinct_aligned_and_in_window(self):
        for pc in (0x8405b021, 0x8405b120, 0x8405b800):
            with self.subTest(pc=hex(pc)), self.assertRaisesRegex(b.VerificationError, "adapter addresses"):
                b.verify_spans(self.parent, self.child, dict(TARGETS, w28_boot_route=pc))


class LocalInputTests(unittest.TestCase):
    def test_elf_symbols_and_payload_bound_to_child(self):
        parent, child, elf = image_fixture()
        self.assertEqual(b.verify_images(parent, child, elf)["boundaries"], 69)
        for pc in (0x8405b020, 0x8405b422):  # zero-size label entry; sized function body
            with self.subTest(pc=hex(pc)), self.assertRaisesRegex(b.VerificationError, "ELF/CODE"):
                b.verify_images(parent, edit(child, pc - b.CODE_BASE, b"\x85"), elf)
        swapped = dict(TARGETS, w28_boot_route=TARGETS["w28_small_ptr_route"],
                       w28_small_ptr_route=TARGETS["w28_boot_route"])
        with self.assertRaisesRegex(b.VerificationError, "W28 builder"):
            b.verify_images(*image_fixture(swapped))

    def test_elf_table_bounds_and_missing_definition(self):
        parent, child, elf = image_fixture()
        with self.assertRaisesRegex(b.VerificationError, "section table"):
            b.verify_images(parent, child, elf[:-1])
        missing = dict(TARGETS)
        del missing["w28_finish_route"]
        with self.assertRaisesRegex(b.VerificationError, "missing builder adapter"):
            b.verify_images(*image_fixture(missing))

    def test_gap_inherited_code_and_window_endpoint_fenced(self):
        parent, child, elf = image_fixture()
        for pc in (0x84004d0e, 0x84004e75, 0x84059000, 0x8405b800):
            with self.subTest(pc=hex(pc)), self.assertRaisesRegex(b.VerificationError, hex(pc)):
                b.verify_images(parent, edit(child, pc - b.CODE_BASE, b"\x01"), elf)

    def test_local_file_mode_pins_parent(self):
        data = image_fixture()
        with tempfile.TemporaryDirectory() as folder:
            paths = [Path(folder) / name for name in ("parent.bin", "child.bin", "linked.elf")]
            for path, blob in zip(paths, data):
                path.write_bytes(blob)
            with self.assertRaisesRegex(b.VerificationError, "pinned W27"):
                b.verify_actual(*paths)
            digest = hashlib.sha256(data[0]).hexdigest()
            with patch.object(b, "PARENT_SHA256", digest):  # fixture only; not an actual-mode option
                self.assertEqual(b.verify_actual(*paths)["pinned_parent_sha256"], digest)


if __name__ == "__main__":
    unittest.main()
