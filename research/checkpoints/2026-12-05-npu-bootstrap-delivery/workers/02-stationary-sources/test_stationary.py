import contextlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import unittest

import stationary as st


# Fixed little-endian encodings transcribed from s2–s7 by ISA fields, not
# obtained from reference.S, the verifier's encoder, or a firmware image.
FIXTURE = {name: bytes.fromhex(text) for name, text in {
    "band0": "03 45 85 00 41 11 06 c6 ef d0 1f d3 b2 40 05 45 41 01 82 80",
    "txcheck": (
        "41 11 22 c4 13 06 e0 0b 2a 84 97 d5 00 00 93 85 65 52 "
        "17 d5 00 00 13 05 e5 6a 06 c6 ef 40 5f d5 08 44 ef e0 8f f6 "
        "b2 40 22 44 05 45 41 01 82 80"
    ),
    "pkt": "08 45 41 11 06 c6 ef d0 bf cf b2 40 05 45 41 01 82 80",
    "txpkt": "08 45 41 11 06 c6 ef e0 8f f8 b2 40 05 45 41 01 82 80",
    "ba": "08 45 41 11 06 c6 ef d0 df d5 b2 40 05 45 41 01 82 80",
    "force": "03 45 85 00 41 11 06 c6 ef d0 bf bb b2 40 05 45 41 01 82 80",
}.items()}
CODE_OFFSETS = dict(band0=0xFF88, txcheck=0xFB84, pkt=0xFEBE,
                    txpkt=0xFB2E, ba=0xFEAC, force=0xFF0C)


def flat_fixture():
    data = bytearray(b"\xa5" * 0x10000)
    for name, off in CODE_OFFSETS.items():
        blob = FIXTURE[name]
        data[off:off + len(blob)] = blob
    return bytes(data)


def section_fixture():
    """Minimal synthetic section-based ELF, independent of any toolchain."""
    data = bytearray(52)
    names = bytearray(b"\0")
    headers = [(0,) * 10]
    for name, blob in FIXTURE.items():
        headers.append((len(names), 1, 6, 0x84000000 + CODE_OFFSETS[name],
                        len(data), len(blob), 0, 0, 2, 0))
        names.extend(f".ref.{name}\0".encode("ascii"))
        data.extend(blob)
    headers.append((len(names), 3, 0, 0, len(data), len(names) + 10, 0, 0, 1, 0))
    names.extend(b".shstrtab\0")
    data.extend(names)
    data.extend(bytes(-len(data) % 4))
    shoff = len(data)
    for header in headers:
        data.extend(struct.pack("<10I", *header))
    ident = b"\x7fELF\x01\x01\x01" + bytes(9)
    struct.pack_into("<16sHHIIIIIHHHHHH", data, 0, ident, 2, 243, 1, 0, 0, shoff,
                     1, 52, 0, 0, 40, len(headers), len(headers) - 1)
    return bytes(data)


class WrapperTests(unittest.TestCase):
    def test_exact_bytes_and_nominal_order(self):
        self.assertEqual(st.reference_bytes(), FIXTURE)
        result = st.verify_spans(FIXTURE)
        self.assertEqual(result["total_bytes"], 142)
        self.assertEqual([(w["request_id"], w["name"], w["vma"], w["span_bytes"])
                          for w in result["wrappers"]], [
            (18, "band0", 0x8400FF88, 20), (32, "txcheck", 0x8400FB84, 48),
            (8, "pkt", 0x8400FEBE, 18), (23, "txpkt", 0x8400FB2E, 18),
            (7, "ba", 0x8400FEAC, 18), (12, "force", 0x8400FF0C, 20),
        ])

    def test_argument_widths_all_setter_links_and_returns(self):
        reports = st.verify_spans(FIXTURE)["wrappers"]
        self.assertEqual([len(w["native_calls"]) for w in reports], [1, 2, 1, 1, 1, 1])
        actual = []
        for w in reports:
            arg, setter, ret = w["payload"], w["native_calls"][-1], w["return"]
            self.assertEqual((arg["offset"], arg["destination"]), (8, "a0"))
            self.assertEqual((setter["role"], setter["instruction_bytes"]), ("setter", 4))
            self.assertEqual((ret["value"], ret["instruction_bytes"], ret["link_source"]),
                             (1, 2, "saved incoming ra"))
            actual.append((arg["pc"], arg["base"], arg["mnemonic"], arg["argument_bytes"],
                           arg["instruction_bytes"], setter["pc"], setter["target"],
                           setter["link"], ret["pc"]))
        self.assertEqual(actual, [
            (0x8400FF88, "a0", "lbu", 1, 4, 0x8400FF90, 0x8400DCC0, 0x8400FF94, 0x8400FF9A),
            (0x8400FBA4, "s0", "c.lw", 4, 2, 0x8400FBA6, 0x8400E30E, 0x8400FBAA, 0x8400FBB2),
            (0x8400FEBE, "a0", "c.lw", 4, 2, 0x8400FEC4, 0x8400DBBE, 0x8400FEC8, 0x8400FECE),
            (0x8400FB2E, "a0", "c.lw", 4, 2, 0x8400FB34, 0x8400E2BC, 0x8400FB38, 0x8400FB3E),
            (0x8400FEAC, "a0", "c.lw", 4, 2, 0x8400FEB2, 0x8400DC0E, 0x8400FEB6, 0x8400FEBC),
            (0x8400FF0C, "a0", "lbu", 1, 4, 0x8400FF14, 0x8400DACE, 0x8400FF18, 0x8400FF1E),
        ])

    def test_txcheck_diagnostic_is_separate(self):
        reports = st.verify_spans(FIXTURE)["wrappers"]
        tx, = [w for w in reports if "diagnostic_arguments" in w]
        diag, setter = tx["native_calls"]
        self.assertEqual(diag, {"role": "diagnostic", "pc": 0x8400FBA0, "target": 0x840048F4,
                                "link": 0x8400FBA4, "instruction_bytes": 4})
        self.assertEqual(tx["diagnostic_arguments"], {
            "format_vma": 0x8401D244, "function_name_vma": 0x8401D0B4, "line": 190,
        })
        self.assertEqual(diag["link"], tx["payload"]["pc"])
        self.assertEqual(setter["link"], 0x8400FBAA)
        self.assertNotIn(tx["return"]["pc"], (diag["link"], setter["link"]))

    def test_rejects_corrupt_synthetic_bytes(self):
        for name, index, xor, error in (
            ("band0", 1, 0x40, "wrong payload load"),  # no longer LBU
            ("txcheck", 0x20, 0x03, "expected a 2-byte instruction"),
            ("txcheck", 0x1E, 0x20, "wrong diagnostic JAL"),
            ("txcheck", 0x24, 0x20, "wrong setter JAL"),
            ("txcheck", 0x18, 0x10, "wrong diagnostic reference"),
            ("pkt", -6, 0x0C, "wrong return sequence"),
            ("ba", 4, 0x04, "byte mismatch at 0x8400feb0"),  # wrong saved register
        ):
            with self.subTest(name=name, index=index):
                blob = bytearray(FIXTURE[name])
                blob[index] ^= xor
                with self.assertRaisesRegex(st.VerificationError, error):
                    st.verify_spans({**FIXTURE, name: bytes(blob)})

    def test_requires_complete_exact_span_set(self):
        with self.assertRaisesRegex(st.VerificationError, "exactly the six"):
            st.verify_spans({k: v for k, v in FIXTURE.items() if k != "ba"})
        with self.assertRaisesRegex(st.VerificationError, "expected 20 bytes"):
            st.verify_spans({**FIXTURE, "force": FIXTURE["force"][:-2]})

    def test_flat_extractor_reads_only_the_six_ranges(self):
        reads = []

        class Tracked(io.BytesIO):
            def read(self, length=-1):
                reads.append((self.tell(), length))
                return super().read(length)

        self.assertEqual(st.extract_parent_code(Tracked(flat_fixture())), FIXTURE)
        self.assertEqual(reads, [(off, len(FIXTURE[name])) for name, off in CODE_OFFSETS.items()])
        with self.assertRaisesRegex(st.VerificationError, "short CODE read"):
            st.extract_parent_code(io.BytesIO(flat_fixture()[:0xFF90]))

    def test_elf_extraction_and_layout_checks(self):
        image = section_fixture()
        self.assertEqual(st.extract_reference_elf(image), FIXTURE)
        shoff, = struct.unpack_from("<I", image, 32)
        first = shoff + 40
        for field, fmt, value, error in (
            (16, "<H", 1, "expected a linked"),                 # ET_REL
            (first + 4, "<I", 8, "wrong type"),                # SHT_NOBITS
            (first + 12, "<I", 0x8400FF8A, "wrong type, flags, VMA"),
            (first + 20, "<I", 18, "wrong type, flags, VMA, or span"),
            (first + 16, "<I", len(image), "invalid file range"),
            (shoff + 7 * 40 + 8, "<I", 2, "unexpected allocated section"),
        ):
            with self.subTest(field=field):
                bad = bytearray(image)
                struct.pack_into(fmt, bad, field, value)
                with self.assertRaisesRegex(st.VerificationError, error):
                    st.extract_reference_elf(bad)

    def test_cli_checks_both_local_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            elf, code = Path(tmp) / "reference.elf", Path(tmp) / "fixture.code"
            elf.write_bytes(section_fixture())
            code.write_bytes(flat_fixture())
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(st.main(["--elf", str(elf), "--parent-code", str(code)]), 0)
        result = json.loads(output.getvalue())
        self.assertEqual(result["total_bytes"], 142)
        self.assertEqual(result["verified_inputs"], ["reference_elf", "parent_code_spans"])


PREFIX = os.environ.get("RISCV_PREFIX", "riscv64-unknown-elf-")
AS, LD, READELF = (shutil.which(PREFIX + name) for name in ("as", "ld", "readelf"))


class LinkTests(unittest.TestCase):
    @unittest.skipUnless(AS and LD, "set RISCV_PREFIX for GNU RISC-V binutils")
    def test_relocatable_assembly_links_to_the_independent_fixture(self):
        source = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as tmp:
            obj, elf = Path(tmp) / "reference.o", Path(tmp) / "reference.elf"
            subprocess.run([AS, "-march=rv32imac", "-mabi=ilp32", "-o", str(obj),
                            str(source / "reference.S")], check=True)
            self.assertEqual(struct.unpack_from("<H", obj.read_bytes(), 16)[0], 1)
            if READELF:
                relocs = subprocess.check_output([READELF, "-Wr", str(obj)], text=True)
                for kind, count in (("JAL", 7), ("PCREL_HI20", 2), ("PCREL_LO12_I", 2)):
                    self.assertEqual(len(re.findall(rf"\bR_RISCV_{kind}\b", relocs)), count)
                self.assertNotIn("R_RISCV_RELAX", relocs)
            subprocess.run([LD, "-m", "elf32lriscv", "--no-relax", "--build-id=none",
                            "-T", str(source / "reference.ld"), "-o", str(elf), str(obj)], check=True)
            spans = st.extract_reference_elf(elf.read_bytes())
            self.assertEqual(spans, FIXTURE)
            self.assertEqual(st.verify_spans(spans)["total_bytes"], 142)


if __name__ == "__main__":
    unittest.main()
