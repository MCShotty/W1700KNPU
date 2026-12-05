"""In-memory RV32 ELF / raw fixtures; no compiler, device, or vendor inputs."""

from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import w25_layout as w


BASE = 0x84000000  # Fixture mapping; not a pin taken from the catalogue.
C_PC = w.WINDOW + 32
NOP = b"\x13\x00\x00\x00"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def jal(pc, target, rd):
    """Encode fixture words, including a backward call."""
    d = (target - pc) & 0x1FFFFF
    return struct.pack("<I", 0x6F | rd << 7 | (d & 0xFF000) | (d & 0x800) << 9
                       | (d & 0x7FE) << 20 | (d & 0x100000) << 11)


def long_call(pc, target):
    disp = target - pc
    hi = (disp + 0x800) >> 12
    lo = disp - (hi << 12)
    return struct.pack("<II", ((hi & 0xFFFFF) << 12) | 0x317,
                       ((lo & 0xFFF) << 20) | (6 << 15) | 0xE7)


def put(image, pc, data):
    image[pc - BASE:pc - BASE + len(data)] = data


def change(image, pc, data):
    buf = bytearray(image)
    put(buf, pc, data)
    return bytes(buf)


def read(image, pc, size):
    return image[pc - BASE:pc - BASE + size]


def row(name, pc, data):
    return dict(name=name, pc=pc, bytes=len(data), sha256=sha(data))


def linked_elf(parts, syms, extra=()):
    """Create non-loadable-in-tests ET_EXEC bytes with ordinary section headers."""
    data = bytearray(52)
    headers = [bytes(40)]
    section_names, symbol_names = bytearray(b"\0"), bytearray(b"\0")
    symbols = bytearray(16)
    for name, addr, size, typ, idx in syms:
        symbols.extend(struct.pack("<IIIBBH", len(symbol_names), addr, size, 0x10 | typ, 0, idx))
        symbol_names.extend(name.encode("ascii") + b"\0")

    def add(name, addr, body, flags, typ=1, link=0, info=0, align=2, entsize=0):
        nm = len(section_names)
        section_names.extend(name.encode("ascii") + b"\0")
        data.extend(bytes(-len(data) % align))
        headers.append(struct.pack("<10I", nm, typ, flags, addr, len(data), len(body),
                                   link, info, align, entsize))
        data.extend(body)

    for part in [*parts, *extra]:
        add(*part)
    add(".symtab", 0, symbols, 0, 2, link=len(headers) + 1, info=1, align=4, entsize=16)
    add(".strtab", 0, symbol_names, 0, 3, align=1)
    add(".shstrtab", 0, section_names, 0, 3, align=1)
    data.extend(bytes(-len(data) % 4))
    shoff = len(data)
    data.extend(b"".join(headers))
    data[:52] = struct.pack("<16sHHIIIIIHHHHHH", b"\x7fELF\x01\x01\x01", 2, 243, 1,
                            w.HOOK, 0, shoff, 1, 52, 0, 0, 40, len(headers), len(headers) - 1)
    return bytes(data)


def section_field(elf, i, field):
    return struct.unpack_from("<I", elf, 32)[0] + 40 * i + 4 * field


def set_word(data, off, value):
    return data[:off] + struct.pack("<I", value) + data[off + 4:]


class Fixture:
    def __init__(self, c_pc=C_PC):
        parent = bytearray(w.LIMIT - BASE + 32)
        for i, p in enumerate(w.W24_SECTIONS, 1):
            put(parent, p.span.start, bytes((i,)) * p.span.size)
        w24_tail = w.W24_SECTIONS[-1].span.end
        self.inherited_call = w.W24_SECTIONS[-1].span.start + 8
        put(parent, w24_tail, NOP + b"\x01\x00")
        put(parent, self.inherited_call, jal(self.inherited_call, w.PUBLIC, 1))
        for pc in w.W24_CALLERS:
            put(parent, pc, jal(pc, w.W24_PUBLIC, 1))
        public_size = w.NATIVE["native_pop_id"] - w.PUBLIC
        put(parent, w.PUBLIC, NOP * (public_size // 4))
        put(parent, w.HOOK, struct.pack("<I", 0x00055503))  # lhu a0,0(a0)
        for pc in w.NATIVE.values():
            put(parent, pc, NOP * 2)
        self.parent = bytes(parent)
        self.parent_pin = sha(parent)
        self.w24 = tuple(w.Pin(p.name, p.span, sha(read(parent, p.span.start, p.span.size)))
                         for p in w.W24_SECTIONS)
        self.parts = [
            (".id_entry", w.HOOK, jal(w.HOOK, w.WINDOW, 0), 6),
            (".id_selector", w.WINDOW, NOP * 3, 6),
            (".id_text", c_pc, long_call(c_pc, w.NATIVE["native_release"]) + NOP, 6),
        ]
        self.syms = [("id_body", c_pc, 12, 2, 3), ("w25::body", c_pc, 12, 2, 3),
                     ("put_namespace", w.PUBLIC, 0, 0, 0xFFF1)]
        self.sources = {"id.c": b"/* synthetic file pin */\n", "entry.S": b"# fixture\n"}

        def ref(name, pc, length):
            return row(name, pc, read(parent, pc, length))

        self.m = dict(
            schema=1, raw_base=BASE, elf_entry=w.HOOK,
            sources={name: sha(data) for name, data in self.sources.items()},
            sections={role: row(*p[:3]) for role, p in zip(("entry", "selector", "c"), self.parts)},
            metadata=[".symtab", ".strtab", ".shstrtab"], c_symbol="id_body",
            public=ref("native_put_id", w.PUBLIC, public_size),
            references=[dict(layer="native", functions=[ref(name, pc, 8) for name, pc in w.NATIVE.items()]),
                        dict(layer="second_view", functions=[ref("tail_plus", w24_tail - 6, 12),
                              ref("pop_view", w.NATIVE["native_pop_id"], 8),
                              ref("frame_view", w.HOOK + 4, 8)])],
            aliases={"put_namespace": "native_put_id", "w25::body": "id_body"},
            calls=[dict(pc=c_pc, kind="auipc_jalr", target=w.NATIVE["native_release"]),
                   dict(pc=self.inherited_call, kind="jal", target=w.PUBLIC)],
        )
        self.overlay()
        self.elf = linked_elf(self.parts, self.syms)
        self.seal()

    def overlay(self):
        image = bytearray(self.parent)
        for _, pc, data, _ in self.parts:
            put(image, pc, data)
        self.child = bytes(image)

    def seal(self):
        self.m["files"] = dict(parent_code=sha(self.parent), child_code=sha(self.child), elf=sha(self.elf))

    def manifest(self):
        return json.dumps(self.m, sort_keys=True).encode("utf-8")

    def synthetic_pins(self):
        # No manifest/CLI switch to substitute the shipped W24 pins.
        return patch.multiple(w, W24_CODE_SHA256=self.parent_pin, W24_SECTIONS=self.w24)

    def verify(self, *, blob=None, pin=None):
        blob = self.manifest() if blob is None else blob
        with self.synthetic_pins():
            return w.verify(blob, sha(blob) if pin is None else pin, self.parent, self.child,
                            self.elf, self.sources)


class LayoutTests(unittest.TestCase):
    def test_accounting_and_annotations(self):
        f = Fixture()
        r = f.verify()
        self.assertEqual(r["sections"]["c"]["pc"], C_PC)
        totals = r["totals"]
        self.assertEqual(totals["changed_entry_bytes"], 4)
        self.assertEqual(totals["selector_glue_bytes"], 12)
        self.assertEqual(totals["new_executable_c_bytes"], 12)
        self.assertEqual(totals["w25_footprint_bytes"], 28)
        differences = sum(a != b for a, b in zip(f.parent, f.child))
        self.assertEqual(totals["different_raw_bytes"], differences)
        self.assertLess(differences, 28)  # Zero bytes still occupy section space.
        refs = {row["name"]: row for row in r["references"]}
        frame = refs["native_put_id"]
        self.assertEqual(frame["replaced_bytes"], 4)
        self.assertEqual([(p["pc"], p["end"]) for p in frame["stationary"]],
                         [(w.PUBLIC, w.HOOK), (w.HOOK + 4, w.NATIVE["native_pop_id"])])
        self.assertEqual((refs["tail_plus"]["net_bytes"], refs["tail_plus"]["overlap_bytes"]), (6, 6))
        self.assertEqual(refs["pop_view"]["net"], [])
        self.assertEqual(refs["frame_view"]["net"], [])
        expected = 4 + 20 + 490 + frame["bytes"] - 4 + 4 * 8 + 6
        self.assertEqual(totals["unique_stationary_bytes"], expected)
        self.assertEqual(totals["unique_accounted_bytes"], expected + 28)
        calls = {call["pc"]: call for call in r["calls"]}
        self.assertEqual((calls[C_PC]["owner"], calls[C_PC]["link"]), ("c", C_PC + 8))
        self.assertEqual(calls[f.inherited_call]["owner"], "inherited")
        self.assertEqual(calls[0x8400ED8E]["link"], 0x8400ED92)
        self.assertEqual(calls[0x8400EDD8]["link"], 0x8400EDDC)
        self.assertEqual({alias["name"] for alias in r["aliases"]}, {"put_namespace", "w25::body"})
        self.assertTrue(all(a["additional_implementation_bytes"] == 0 for a in r["aliases"] + r["calls"]))

    def test_exact_section_ranges(self):
        self.assertEqual(Fixture(w.LIMIT - 12).verify()["sections"]["c"]["end"], w.LIMIT)
        for role, field, value, error in (
            ("entry", "bytes", 2, "four-byte hook"),
            ("c", "bytes", 10, "exact range"),
            ("c", "pc", C_PC + 2, "exact range"),
            ("c", "pc", w.LIMIT - 2, "outside window"),
            ("c", "pc", w.WINDOW + 2, "overlap: W25 section VMAs"),
            ("c", "pc", True, "invalid RV32 PC"),
        ):
            with self.subTest(role=role, field=field, value=value):
                f = Fixture()
                f.m["sections"][role][field] = value
                with self.assertRaisesRegex(w.LayoutError, error):
                    f.verify()

    def test_extra_and_duplicate_elf_sections(self):
        for name, flags, list_in_metadata, error in (
            (".more", 6, False, "section set"),
            (".more", 6, True, "unexpected allocated or executable"),
            (".empty", 2, True, "unexpected allocated or executable"),
            (".ignored", 0, False, "section set"),
            (".id_text", 6, False, "duplicate ELF section name"),
        ):
            with self.subTest(name=name, flags=flags, listed=list_in_metadata):
                f = Fixture()
                f.elf = linked_elf(f.parts, f.syms, [(name, w.LIMIT, b"" if name == ".empty" else NOP, flags)])
                if list_in_metadata:
                    f.m["metadata"].append(name)
                f.seal()
                with self.assertRaisesRegex(w.LayoutError, error):
                    f.verify()

    def test_elf_parser_bounds_and_flags(self):
        elf = Fixture().elf
        offset = struct.unpack_from("<I", elf, section_field(elf, 1, 4))[0]
        for invalid, message in (
            (elf[:-1], "out of ELF file: section table"),
            (set_word(elf, section_field(elf, 2, 4), offset), "overlap: ELF file ranges"),
            (set_word(elf, section_field(elf, 3, 4), len(elf)), "out of ELF file: .id_text"),
            (set_word(elf, section_field(elf, 3, 2), 7), "permissions or exact range"),
            (set_word(elf, section_field(elf, 3, 1), 8), "section type"),
            (set_word(elf, 24, w.HOOK + 2), "wrong ELF entry"),
            (elf[:18] + b"\x03\x00" + elf[20:], "RV32 ELF"),
        ):
            with self.subTest(message=message):
                f = Fixture()
                f.elf = invalid
                f.seal()
                with self.assertRaisesRegex(w.LayoutError, message):
                    f.verify()

    def test_exact_symbols_and_alias_identity(self):
        for i, symbol, error in (
            (0, ("id_body", C_PC, 10, 2, 3), "wrong C function symbol"),
            (0, ("id_body", C_PC, 12, 2, 0xFFF1), "wrong C function symbol"),
            (1, ("w25::body", C_PC + 2, 12, 2, 3), "wrong alias"),
            (1, ("w25::body", C_PC, 12, 2, 2), "wrong alias"),
            (2, ("put_namespace", w.PUBLIC, 2, 0, 0xFFF1), "wrong alias"),
            (2, ("id_body", w.PUBLIC, 0, 0, 0xFFF1), "ambiguous ELF symbol"),
        ):
            with self.subTest(symbol=symbol):
                f = Fixture()
                f.syms[i] = symbol
                f.elf = linked_elf(f.parts, f.syms)
                f.seal()
                with self.assertRaisesRegex(w.LayoutError, error):
                    f.verify()

    def test_rehashed_child_mismatches(self):
        for pc, error in ((C_PC, "ELF/raw mismatch"), (w.WINDOW + 14, "outside W25 sections"),
                          (w.LIMIT + 30, "outside W25 sections"),
                          (w.NATIVE["native_release"], "stationary reference mismatch"),
                          (w.PUBLIC, "stationary reference mismatch: native_put_id")):
            with self.subTest(pc=pc):
                f = Fixture()
                old = read(f.child, pc, 1)[0]
                f.child = change(f.child, pc, bytes([old ^ 1]))
                f.seal()
                with self.assertRaisesRegex(w.LayoutError, error):
                    f.verify()

    def test_parent_window_and_hook_preimage(self):
        for pc, data, error in ((w.LIMIT - 2, b"\x01\0", "parent window is not zero"),
                                (w.HOOK, NOP, "preimage is not a halfword load")):
            with self.subTest(pc=pc):
                f = Fixture()
                f.parent = change(f.parent, pc, data)
                f.parent_pin = sha(f.parent)  # Exercise structure past fixture file pins.
                f.overlay()
                f.seal()
                with self.assertRaisesRegex(w.LayoutError, error):
                    f.verify()

    def test_rehashed_hook_with_wrong_link_or_target(self):
        for rd, target in ((1, w.WINDOW), (0, w.WINDOW + 2)):
            with self.subTest(rd=rd, target=target):
                f = Fixture()
                hook = jal(w.HOOK, target, rd)
                f.parts[0] = (".id_entry", w.HOOK, hook, 6)
                f.m["sections"]["entry"] = row(*f.parts[0][:3])
                f.overlay()
                f.elf = linked_elf(f.parts, f.syms)
                f.seal()
                with self.assertRaisesRegex(w.LayoutError, "not a no-link jump"):
                    f.verify()

    def test_reference_pins_and_invalid_overlap(self):
        f = Fixture()
        f.m["references"][0]["functions"][0]["sha256"] = "0" * 64
        with self.assertRaisesRegex(w.LayoutError, "SHA-256 mismatch: reference"):
            f.verify()
        f = Fixture()
        f.m["references"][0]["functions"].append(row("overlap", w.NATIVE["native_acquire"] + 2, b"\0" * 4))
        with self.assertRaisesRegex(w.LayoutError, "overlap: native"):
            f.verify()
        f = Fixture()
        f.m["references"][1]["functions"].append(row("not_stationary", w.HOOK, read(f.parent, w.HOOK, 4)))
        with self.assertRaisesRegex(w.LayoutError, "reference overlaps the W25 patch"):
            f.verify()

    def test_link_annotations_are_validated(self):
        f = Fixture()
        f.m["calls"][0]["target"] += 2
        with self.assertRaisesRegex(w.LayoutError, "wrong linked call"):
            f.verify()
        f = Fixture()
        f.m["calls"][0]["pc"] -= 2
        with self.assertRaisesRegex(w.LayoutError, "call crosses section boundary"):
            f.verify()

    def test_file_source_and_manifest_hashes(self):
        f = Fixture()
        with self.assertRaisesRegex(w.LayoutError, "not the pinned W24 parent CODE"):
            w.verify(f.manifest(), sha(f.manifest()), f.parent, f.child, f.elf, f.sources)
        with self.assertRaisesRegex(w.LayoutError, "SHA-256 mismatch: manifest"):
            f.verify(pin="0" * 64)
        with self.assertRaisesRegex(w.LayoutError, "duplicate JSON key"):
            f.verify(blob=b'{"schema": 1, "schema": 1}')
        f.elf = f.elf[:-1]
        with self.assertRaisesRegex(w.LayoutError, "SHA-256 mismatch: elf"):
            f.verify()
        f = Fixture()
        f.sources["entry.S"] += b"# changed\n"
        with self.assertRaisesRegex(w.LayoutError, "SHA-256 mismatch: source entry.S"):
            f.verify()
        f = Fixture()
        f.m["sources"]["../id.c"] = f.m["sources"]["id.c"]
        with self.assertRaisesRegex(w.LayoutError, "unsafe source basename"):
            f.verify()

    def test_cli_local_files(self):
        f = Fixture()
        with TemporaryDirectory() as directory:
            root = Path(directory)
            sources = root / "src"
            sources.mkdir()
            for name, data in f.sources.items():
                (sources / name).write_bytes(data)
            args = []
            for flag, data in (("manifest", f.manifest()), ("parent-code", f.parent),
                               ("child-code", f.child), ("elf", f.elf)):
                file = root / flag
                file.write_bytes(data)
                args.extend(["--" + flag, str(file)])
            args.extend(["--source-dir", str(sources), "--manifest-sha256", sha(f.manifest())])
            with f.synthetic_pins(), redirect_stdout(io.StringIO()) as out:
                self.assertEqual(w.main(args), 0)
            self.assertEqual(json.loads(out.getvalue()), f.verify())


if __name__ == "__main__":
    unittest.main()
