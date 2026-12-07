"""Run with python3 test_reader.py on x86-64 Linux (C11 cc and GNU objdump).

Tests use only a locally built hosted executable. CC and OBJDUMP are optional
host tool overrides. The instruction check applies to this optimized build.
"""

import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import unittest


CONTRACT = """\
#include <stdint.h>
extern volatile uint32_t w31_resident_declaration;
extern uint32_t w31_read_resident(void);
"""

DRIVER = r"""
#include <stddef.h>
#include <stdio.h>

static volatile uint32_t oracle_cell;

enum continuation { WAIT, SPAN };

static int fail(size_t step, unsigned pass, const char *check)
{
    fprintf(stderr, "step %zu, read %u: %s\n", step, pass, check);
    return 1;
}

int main(void)
{
    static const struct {
        uint32_t token;
        enum continuation expected;
    } samples[] = {
        {UINT32_C(0), WAIT},
        {UINT32_C(1), SPAN},
        {UINT32_C(0x80000000), SPAN},
        {UINT32_C(0), WAIT},
        {UINT32_MAX, SPAN},
        {UINT32_C(0x01020304), SPAN},
        {UINT32_C(0), WAIT},
    };

    /* Update the same objects across calls, including distinct nonzero words.
       The harness alone seeds them; tokens are data, not pointers. */
    for (size_t i = 0; i < sizeof samples / sizeof samples[0]; ++i) {
        w31_resident_declaration = samples[i].token;
        oracle_cell = samples[i].token;
        for (unsigned pass = 1; pass <= 2; ++pass) {
            const uint32_t reference = oracle_cell;
            const uint32_t before = w31_resident_declaration;
            const uint32_t got = w31_read_resident();
            const uint32_t after = w31_resident_declaration;

            /* Model the two native branch directions, not the native route. */
            const enum continuation first = reference != 0 ? SPAN : WAIT;
            const enum continuation retry = reference == 0 ? WAIT : SPAN;
            const enum continuation reader = got == 0 ? WAIT : SPAN;

            if (before != samples[i].token || reference != samples[i].token)
                return fail(i, pass, "fixture did not hold the seeded word");
            if (after != before)
                return fail(i, pass, "declaration changed during the call");
            if (reader != first || reader != retry || reader != samples[i].expected)
                return fail(i, pass, "zero/nonzero continuation mismatch");
            if (got != reference)
                return fail(i, pass, "differential word mismatch (including reread)");
        }
    }
    return 0;
}
"""


def run(*argv):
    result = subprocess.run(
        argv, capture_output=True, text=True, timeout=30,
        env={**os.environ, "LC_ALL": "C"},
    )
    if result.returncode:
        raise AssertionError(
            f"{shlex.join(argv)} exited {result.returncode}\n"
            f"{result.stdout}{result.stderr}"
        )
    return result.stdout


def symbol(table, name, kind):
    rows = [row.split() for row in table.splitlines()]
    entries = [r for r in rows if len(r) == 6 and r[2] == kind and r[-1] == name]
    if len(entries) != 1:
        raise AssertionError(f"expected one defined {kind} symbol for {name}")
    entry, = entries
    return int(entry[0], 16), int(entry[4], 16)  # virtual address and size


def function_bytes(disassembly, entry, size):
    body = bytearray()
    for address, raw in re.findall(
        r"(?m)^[ \t]*([0-9a-f]+):\t([0-9a-f ]+)\t", disassembly
    ):
        if int(address, 16) != entry + len(body):
            raise AssertionError("reader disassembly is not contiguous")
        body.extend(bytes.fromhex(raw))
    if len(body) != size:
        raise AssertionError("reader disassembly does not cover the whole symbol")
    return bytes(body)


def require_one_load_no_stores(body, entry, cell):
    # Complete x86-64 allowlist: MOV eax,[rip+disp32]; RET. Exactly one
    # four-byte declaration read and no stores. RET's implicit stack read of
    # the return PC is separate; there is no stack-frame data traffic.
    if len(body) != 7 or body[:2] != b"\x8b\x05" or body[6:] != b"\xc3":
        raise AssertionError("expected only one 32-bit RIP-relative load and RET")
    disp = int.from_bytes(body[2:6], "little", signed=True)
    if entry + 6 + disp != cell:
        raise AssertionError("the load does not address the resident declaration")


class ReaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory(prefix="w31-reader-")
        cls.addClassCleanup(temp.cleanup)
        tempdir = Path(temp.name)
        contract = tempdir / "contract.h"
        contract.write_text(CONTRACT, encoding="ascii")
        driver = tempdir / "driver.c"
        driver.write_text(DRIVER, encoding="ascii")
        cls.exe = str(tempdir / "reader-test")
        cc = shlex.split(os.environ.get("CC", "cc"))
        cls.objdump = shlex.split(os.environ.get("OBJDUMP", "objdump"))
        proposal = Path(__file__).resolve().with_name("proposal.c")
        # Force the contract into both TUs so the definition must agree with
        # the volatile declaration. No LTO: the driver calls the linked reader.
        run(*cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-fno-pic", "-fno-pie", "-no-pie", "-fno-lto",
            "-fno-stack-protector", "-fcf-protection=none",
            "-include", str(contract), str(proposal), str(driver), "-o", cls.exe)

    def test_differential_read_only_and_rereads(self):
        # Snapshot/value checks cannot detect a same-value store or extra load.
        run(self.exe)

    def test_linked_reader_accesses(self):
        table = run(*self.objdump, "-t", self.exe)
        self.assertIn("file format elf64-x86-64", table)
        entry, size = symbol(table, "w31_read_resident", "F")
        cell, width = symbol(table, "w31_resident_declaration", "O")
        self.assertEqual(width, 4)
        disassembly = run(*self.objdump, "-d", "-w",
                          "--disassemble=w31_read_resident", self.exe)
        require_one_load_no_stores(function_bytes(disassembly, entry, size), entry, cell)

    def test_instruction_check_rejects_inert_controls(self):
        # Byte fixtures for the verifier only; never executed. These addresses
        # are verifier metadata, unrelated to the value-token samples.
        entry, cell = 0x1000, 0x2000
        disp = (cell - (entry + 6)).to_bytes(4, "little", signed=True)
        next_disp = (cell - (entry + 12)).to_bytes(4, "little", signed=True)
        load, ret = b"\x8b\x05" + disp, b"\xc3"
        require_one_load_no_stores(load + ret, entry, cell)
        for label, body, target in (
            ("duplicate load", load + b"\x8b\x05" + next_disp + ret, cell),
            ("same-value store", load + b"\x89\x05" + next_disp + ret, cell),
            ("wrong declaration", load + ret, cell + 4),
        ):
            with self.subTest(label=label), self.assertRaises(AssertionError):
                require_one_load_no_stores(body, entry, target)


if __name__ == "__main__":
    unittest.main()
