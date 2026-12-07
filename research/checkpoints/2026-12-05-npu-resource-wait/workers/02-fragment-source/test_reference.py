"""Inert static controls; optional local cross-toolchain build in a temp dir."""

from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import reference as ref


BASE = 0x84000000
FIRST, WAIT, CALL, RETRY, SPAN = (0x84004F0A, 0x84004F0E, 0x84004F12,
                                 0x84004F16, 0x84004F1A)
W28, W28_END = 0x84004E76, 0x84004F4A
DUMMY_CALLEE = 0x84001000
# ISA-derived words for test artifacts only; never assembly inputs.
FIRST_PAIR = struct.pack("<HH", 0x401c, 0xe799)
RETRY_PAIR = struct.pack("<HH", 0x401c, 0xdbfd)


def jal(pc, target, rd):
    off = target - pc
    assert off % 2 == 0 and -(1 << 20) <= off < 1 << 20
    imm = off & 0x1fffff
    return struct.pack("<I", 0x6f | rd << 7 | ((imm & 0x0ff000) << 0) |
                       ((imm & 0x000800) << 9) | ((imm & 0x0007fe) << 20) |
                       ((imm & 0x100000) << 11))


def changed(data, off, replacement):
    return data[:off] + replacement + data[off + len(replacement):]


def image(marker):
    data = bytearray(W28_END - BASE)
    data[0] = marker  # The two comparators are distinct outside the audited window.
    data[FIRST - BASE:SPAN - BASE] = (FIRST_PAIR + struct.pack("<I", 0x06400513) +
                                      jal(CALL, DUMMY_CALLEE, 1) + RETRY_PAIR)
    return bytes(data)


def elf_fixture(first=FIRST_PAIR, retry=RETRY_PAIR, names=(b".rw_first", b".rw_retry")):
    strings = b"\0" + b"\0".join((*names, b".shstrtab")) + b"\0"
    shoff = (0x88 + len(strings) + 3) & ~3
    data = bytearray(shoff + 4 * 40)
    struct.pack_into("<16sHHIIIIIHHHHHH", data, 0, b"\x7fELF\x01\x01\x01" + b"\0" * 9,
                     2, 243, 1, FIRST, 52, shoff, 1, 52, 32, 2, 40, 4, 3)
    for i, (pc, pair, name) in enumerate(zip((FIRST, RETRY), (first, retry), names)):
        off = 0x80 + i * 4
        data[off:off + 4] = pair
        struct.pack_into("<8I", data, 52 + i * 32, 1, off, pc, pc, 4, 4, 5, 2)
        struct.pack_into("<10I", data, shoff + (i + 1) * 40,
                         strings.index(name), 1, 6, pc, off, 4, 0, 0, 2, 0)
    data[0x88:0x88 + len(strings)] = strings
    struct.pack_into("<10I", data, shoff + 3 * 40,
                     strings.index(b".shstrtab"), 3, 0, 0, 0x88, len(strings), 0, 0, 1, 0)
    return bytes(data)


class ReferenceTest(unittest.TestCase):
    def setUp(self):
        self.elf, self.shipping, self.parent = elf_fixture(), image(1), image(2)

    def check(self, elf=None, **kwargs):
        return ref.verify(self.elf if elf is None else elf,
                          **{"shipping": self.shipping, "parent": self.parent, **kwargs})

    def test_exact_decisions_and_real_link(self):
        out = self.check(stock=elf_fixture(names=(b".stock_start", b".stock_retry")))
        self.assertEqual(set(out["comparisons"]), {"shipping", "parent", "stock_elf"})
        first, retry = out["fragments"]
        self.assertEqual((first["branch"], first["branch_pc"], first["displacement"],
                          first["taken"], first["fallthrough"]),
                         ("c.bnez", "0x84004f0c", 14, hex(SPAN), hex(WAIT)))
        self.assertEqual((retry["branch"], retry["branch_pc"], retry["displacement"],
                          retry["taken"], retry["fallthrough"]),
                         ("c.beqz", "0x84004f18", -10, hex(WAIT), hex(SPAN)))
        delay = out["delay"]
        self.assertEqual((delay["extent"], delay["call_pc"], delay["link_pc"],
                          delay["direct_target"], delay["argument_a0"]),
                         ([hex(WAIT), hex(RETRY)], hex(CALL), hex(RETRY), hex(DUMMY_CALLEE), 100))

    def test_reject_load_and_branch_mutations(self):
        for word_offset, word, why in (
            (0x80, 0x409c, "c.lw"),       # wrong base register
            (0x82, 0xc799, "c.bnez"),     # wrong polarity, same displacement
            (0x82, 0xeb81, "displacement"),  # +16 from load PC would be wrong
            (0x86, 0xdfe5, "displacement"),  # -8 from load PC would be wrong
            (0x86, 0xcbfd, "displacement"),  # dropped sign bit
        ):
            with self.subTest(word_offset=word_offset, word=word):
                with self.assertRaisesRegex(ref.InvalidEvidence, why):
                    self.check(changed(self.elf, word_offset, struct.pack("<H", word)))

    def test_disjoint_sections_and_loads(self):
        shoff, = struct.unpack_from("<I", self.elf, 32)
        for off, value, why in (
            (shoff + 40 + 20, 12, "exactly four bytes"),  # first section fills the gap
            (shoff + 80 + 12, FIRST + 2, "exactly four bytes"),  # overlapping VMAs
            (shoff + 80 + 16, 0x82, "file extents overlap"),
            (52 + 20, 12, "PT_LOAD extents"),  # zero-fill would cover the gap
        ):
            with self.subTest(off=off), self.assertRaisesRegex(ref.InvalidEvidence, why):
                self.check(changed(self.elf, off, struct.pack("<I", value)))

    def test_each_original_comparator_is_checked(self):
        for role in ("shipping", "parent"):
            for pc in (FIRST, RETRY):
                bad = changed(getattr(self, role), pc - BASE, b"\0")
                with self.subTest(role=role, pc=pc), self.assertRaisesRegex(ref.InvalidEvidence, role):
                    self.check(**{role: bad})
        with self.assertRaisesRegex(ref.InvalidEvidence, "stock ELF: .rw_retry differs"):
            self.check(stock=elf_fixture(retry=FIRST_PAIR))
        with self.assertRaisesRegex(ref.MissingEvidence, "shipping: flat code does not cover"):
            self.check(shipping=self.shipping[:RETRY - BASE])
        with self.assertRaisesRegex(ref.InvalidEvidence, "SHA-256 does not match"):
            self.check(pinned=True)

    def test_equal_bytes_alone_do_not_prove_delay(self):
        other_call = jal(CALL, DUMMY_CALLEE + 2, 1)
        with self.assertRaisesRegex(ref.InvalidEvidence, "shipping: native delay .* differ"):
            self.check(shipping=changed(self.shipping, CALL - BASE, other_call))
        for pc, bad, why in (
            (CALL, jal(CALL, DUMMY_CALLEE, 0), "jal with rd=x1"),
            (WAIT, struct.pack("<I", 0x06300513), "addi a0,x0,100"),
            (CALL, jal(CALL, CALL, 1), "callee inside the wait window"),
        ):
            with self.subTest(pc=pc, why=why), self.assertRaisesRegex(ref.InvalidEvidence, why):
                self.check(parent=changed(self.parent, pc - BASE, bad),
                           shipping=changed(self.shipping, pc - BASE, bad))

    def test_optional_child_keeps_w28_neighbors(self):
        child = self.parent
        for pc in (FIRST, RETRY):
            child = changed(child, pc - BASE, jal(pc, 0x8405D000, 0))
        out = self.check(child=child)
        section = out["setup_builder"]
        lo, hi = W28 - BASE, W28_END - BASE
        self.assertEqual(section["before_sha256"], hashlib.sha256(self.parent[lo:hi]).hexdigest())
        self.assertEqual(section["after_sha256"], hashlib.sha256(child[lo:hi]).hexdigest())
        self.assertNotEqual(section["before_sha256"], section["after_sha256"])
        self.assertEqual(section["unchanged_outside_spans"], 204)
        self.assertEqual(section["allowed_spans"], [[hex(FIRST), hex(WAIT)], [hex(RETRY), hex(SPAN)]])
        self.assertIn("child", out["delay"]["compared"])
        with self.assertRaisesRegex(ref.InvalidEvidence, "outside the two decision spans"):
            self.check(child=changed(child, SPAN - BASE, b"\x01"))
        with self.assertRaisesRegex(ref.InvalidEvidence, "child: native delay .* differ"):
            self.check(child=changed(child, CALL - BASE, jal(CALL, DUMMY_CALLEE + 2, 1)))

    def test_cli_file_inputs_and_missing_evidence(self):
        def run(argv):
            output = io.StringIO()
            with patch.dict(os.environ, {}, clear=True), redirect_stdout(output):
                code = ref.main(argv)
            return code, json.loads(output.getvalue())

        code, summary = run([])
        self.assertEqual((code, summary["status"]), (2, "missing"))
        with tempfile.TemporaryDirectory() as tmp:
            elf, ship, parent = (Path(tmp) / name for name in ("sample.elf", "shipping", "parent"))
            args = ["--elf", str(elf), "--shipping", str(ship), "--parent", str(parent), "--fixture"]
            self.assertEqual(run(args)[0], 2)
            for path, data in ((elf, self.elf), (ship, self.shipping), (parent, self.parent)):
                path.write_bytes(data)
            code, summary = run(args)
            self.assertEqual((code, summary["status"]), (0, "verified"))
            self.assertFalse(summary["w31_parent_pin_checked"])
            self.assertEqual(run(args + ["--shipping", str(parent)])[0], 1)
            self.assertEqual(run(args + ["--stock-elf", str(Path(tmp) / "absent")])[0], 2)

    def test_builds_independently_with_available_cross_tools(self):
        builders = []
        for prefix in ("riscv64-unknown-elf", "riscv32-unknown-elf", "riscv64-linux-gnu",
                       "riscv32-linux-gnu"):
            assembler, linker = (shutil.which(prefix + suffix) for suffix in ("-as", "-ld"))
            if assembler and linker:
                builders.append((prefix, [assembler], linker))
                break
        clang, lld = shutil.which("clang"), shutil.which("ld.lld")
        if clang and lld:
            targets = subprocess.run([clang, "--print-targets"], capture_output=True, text=True)
            if targets.returncode == 0 and "riscv32" in targets.stdout:
                builders.append(("LLVM", [clang, "--target=riscv32-unknown-elf", "-c"], lld))
        if not builders:
            self.skipTest("no RV32 GNU cross-binutils or RV32 clang/ld.lld")
        here = Path(__file__).resolve().parent
        for label, assembler, linker in builders:
            with self.subTest(toolchain=label), tempfile.TemporaryDirectory() as tmp:
                obj, elf = Path(tmp) / "reference.o", Path(tmp) / "reference.elf"
                commands = (
                    assembler + ["-march=rv32ic", "-mabi=ilp32", "-mno-relax", "-o", str(obj),
                                 str(here / "reference.S")],
                    [linker, "-m", "elf32lriscv", "--no-relax", "-T", str(here / "reference.ld"),
                     "-o", str(elf), str(obj)],
                )
                for command in commands:
                    result = subprocess.run(command, cwd=tmp, capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                # Only after the build do inert comparators enter the check.
                out = self.check(elf.read_bytes())
                self.assertEqual([f["displacement"] for f in out["fragments"]], [14, -10])


if __name__ == "__main__":
    unittest.main()
