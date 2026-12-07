"""Read-only static comparison of an independently assembled RV32C ELF.

Build from the two source files alone, for example with GNU cross-binutils:
  riscv64-unknown-elf-as -march=rv32ic -mabi=ilp32 -mno-relax -o reference.o reference.S
  riscv64-unknown-elf-ld -m elf32lriscv --no-relax -T reference.ld -o reference.elf reference.o
Or use clang --target=riscv32-unknown-elf with the same -march/-mabi/-mno-relax
flags and -c, and ld.lld with the same link flags.

W31_REFERENCE_ELF=reference.elf python3 reference.py
also needs W31_SHIPPING_CODE and W31_PARENT_CODE (flat at 0x84000000).
The CLI can additionally compare W31_STOCK_ELF and check the protected W28
extent in W31_CHILD_CODE. See --help for explicit paths. The output is a
local static summary, not a public receipt or a runtime observation.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
from typing import NamedTuple


BASE = 0x84000000
FIRST, WAIT, DELAY, RETRY, SPAN = (0x84004F0A, 0x84004F0E, 0x84004F12,
                                  0x84004F16, 0x84004F1A)
W28_START, W28_SIZE, ROUTE = 0x84004E76, 212, 0x8405D000
# s1 pins W30 CODE; s2 records its .setup_builder in cohorts.child.
PARENT_SHA256 = "6104a1fd77b253980a0f69b3ebd1cf4bff7dd159bed9c5f4d88ad906bbfa9e0d"
W28_SHA256 = "5bb6c2b8af01dfcde80c8a78defdd7257f36e84035da6b9bd90512f84ff11ff2"


class Fragment(NamedTuple):
    name: str
    pc: int
    nonzero: bool
    target: int
    fallthrough: int


FRAGMENTS = (Fragment(".rw_first", FIRST, True, SPAN, WAIT),
             Fragment(".rw_retry", RETRY, False, WAIT, SPAN))


class InvalidEvidence(ValueError):
    pass


class MissingEvidence(ValueError):
    pass


def need(condition, message):
    if not condition:
        raise InvalidEvidence(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def extent(start, size):
    return [hex(start), hex(start + size)]


class Section(NamedTuple):
    name: bytes
    kind: int
    flags: int
    vma: int
    off: int
    size: int

    def executable(self):
        return self.kind == 1 and self.flags & 7 == 6  # PROGBITS, ALLOC+EXEC, not WRITE


class Elf32:
    """Only the ordinary non-extended RV32 little-endian executable layout."""

    EHDR = struct.Struct("<16sHHIIIIIHHHHHH")
    SHDR = struct.Struct("<10I")
    PHDR = struct.Struct("<8I")

    def __init__(self, data, role):
        self.data, self.role = data, role
        ident, kind, machine, version, _, phoff, shoff, self.flags, ehsize, \
            phsize, phnum, shsize, shnum, shstr = self.EHDR.unpack(
                self.read(0, self.EHDR.size))
        need(ident[:7] == b"\x7fELF\x01\x01\x01" and
             (kind, machine, version, ehsize) == (2, 243, 1, self.EHDR.size),
             f"{role}: expected a linked little-endian RV32 ELF")
        need(shoff > 0 and shsize == self.SHDR.size and 0 < shstr < shnum < 0xff00,
             f"{role}: missing or unsupported section table")
        rows = list(self.SHDR.iter_unpack(self.read(shoff, shnum * shsize)))
        need(rows[shstr][1] == 3, f"{role}: missing section name string table")
        names = self.read(rows[shstr][4], rows[shstr][5])
        self.sections = []
        for idx, kind, flags, vma, off, size, *_ in rows:
            end = names.find(b"\0", idx)
            need(end >= 0, f"{role}: invalid section name offset")
            if kind not in (0, 8):  # NULL and NOBITS have no file bytes
                need(off <= len(data) - size, f"{role}: truncated section bytes")
            self.sections.append(Section(names[idx:end], kind, flags, vma, off, size))

        self.loads = []
        if phnum:
            need(phoff > 0 and phnum < 0xffff and phsize == self.PHDR.size,
                 f"{role}: unsupported program header table")
            for kind, off, vma, _, filesz, memsz, flags, _ in self.PHDR.iter_unpack(
                    self.read(phoff, phnum * phsize)):
                if kind == 1:  # PT_LOAD
                    self.loads.append((off, vma, filesz, memsz, flags))

    def read(self, off, size):
        need(0 <= off <= len(self.data) - size and size >= 0,
             f"{self.role}: truncated ELF range")
        return self.data[off:off + size]

    def code_at(self, pc, size):
        # The stock ELF's section names need not match the reference's.
        overlaps = [s for s in self.sections if s.flags & 2 and s.size and
                    s.vma < pc + size and pc < s.vma + s.size]
        need(len(overlaps) == 1, f"{self.role}: missing or ambiguous code at {pc:#010x}")
        s = overlaps[0]
        need(s.executable() and s.vma <= pc and pc + size <= s.vma + s.size,
             f"{self.role}: incomplete executable fragment at {pc:#010x}")
        return self.read(s.off + pc - s.vma, size)


def reference_pairs(elf):
    need(elf.flags & 1, "reference: ELF does not declare RVC")
    need(not any(s.size and s.kind in (4, 9) for s in elf.sections),
         "reference: unexpected remaining relocations")
    sections = []
    for f in FRAGMENTS:
        matches = [s for s in elf.sections if s.name == f.name.encode("ascii")]
        need(len(matches) == 1, f"reference: expected one {f.name} section")
        s = matches[0]
        need(s.executable() and (s.vma, s.size) == (f.pc, 4),
             f"reference: {f.name} must be RX at {f.pc:#010x} and exactly four bytes")
        sections.append(s)
    need(sum(bool(s.flags & 2 and s.size) for s in elf.sections) == 2,
         "reference: unexpected additional allocated bytes")
    first, retry = sections
    need(first.vma + first.size == WAIT and retry.vma == DELAY + 4 and
         WAIT < DELAY < retry.vma, "reference: native delay window is not disjoint")
    need(first.off + first.size <= retry.off or retry.off + retry.size <= first.off,
         "reference: fragment file extents overlap")
    need(sorted(elf.loads) == sorted((s.off, s.vma, 4, 4, 5) for s in sections),
         "reference: PT_LOAD extents must cover only the two disjoint RX fragments")
    return [elf.read(s.off, s.size) for s in sections]


def signed(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def decode_pair(fragment, data):
    load, branch = struct.unpack("<HH", data)
    # CL format: destination and base are both in x8..x15.
    offset = ((load >> 10) & 7) << 3 | ((load >> 6) & 1) << 2 | ((load >> 5) & 1) << 6
    need(load & 0xe003 == 0x4000 and ((load >> 2) & 7, (load >> 7) & 7, offset) == (7, 0, 0),
         f"{fragment.name}: expected c.lw a5,0(s0)")
    mnemonic, funct = ("c.bnez", 7) if fragment.nonzero else ("c.beqz", 6)
    need(branch & 0xe003 == (funct << 13) | 1 and (branch >> 7) & 7 == 7,
         f"{fragment.name}: expected {mnemonic} a5")
    # CB format: immediate bits [8|4:3|7:6|2:1|5], low bit implicit zero.
    imm = (((branch >> 12) & 1) << 8 | ((branch >> 10) & 3) << 3 |
           ((branch >> 5) & 3) << 6 | ((branch >> 3) & 3) << 1 | ((branch >> 2) & 1) << 5)
    displacement = signed(imm, 9)
    pc = fragment.pc + 2
    need((pc + displacement, pc + 2) == (fragment.target, fragment.fallthrough),
         f"{fragment.name}: wrong branch displacement or fallthrough at {pc:#010x}")
    return {"section": fragment.name, "extent": extent(fragment.pc, 4),
            "branch": mnemonic, "branch_pc": hex(pc), "displacement": displacement,
            "taken": hex(pc + displacement), "fallthrough": hex(pc + 2)}


def flat_at(data, role, pc, size):
    off = pc - BASE
    if not 0 <= off <= len(data) - size:
        raise MissingEvidence(f"{role}: flat code does not cover {extent(pc, size)}")
    return data[off:off + size]


def jal_target(word, pc, rd, role):
    need(word & 0x7f == 0x6f and (word >> 7) & 31 == rd,
         f"{role}: expected 32-bit jal with rd=x{rd} at {pc:#010x}")
    imm = ((word >> 31) << 20 | ((word >> 12) & 255) << 12 |
           ((word >> 20) & 1) << 11 | ((word >> 21) & 1023) << 1)
    return (pc + signed(imm, 21)) & 0xffffffff


def verify_delay(parent, shipping, child):
    gap = flat_at(parent, "parent", WAIT, RETRY - WAIT)
    checked = ["parent"]
    for role, image in (("shipping", shipping), ("child", child)):
        if image is not None:
            need(flat_at(image, role, WAIT, RETRY - WAIT) == gap,
                 f"{role}: native delay argument/call bytes differ from parent")
            checked.append(role)
    # Validate the ADDI/JAL form from the input words, not a guessed callee
    # address or copied reference bytes. Unsupported forms do not pass.
    arg, call = struct.unpack("<II", gap)
    need(arg & 0xfffff == (10 << 7) | 0x13 and signed(arg >> 20, 12) == 100,
         "native delay: expected addi a0,x0,100")
    target = jal_target(call, DELAY, 1, "native delay")
    link = DELAY + 4
    need(link == RETRY and not FIRST <= target < SPAN,
         "native delay: bad linked continuation or a callee inside the wait window")
    return {"extent": extent(WAIT, len(gap)), "compared": checked, "argument_a0": 100,
            "call_pc": hex(DELAY), "direct_target": hex(target), "link_pc": hex(link)}


def verify_w28(parent, child, pinned):
    before = flat_at(parent, "parent .setup_builder", W28_START, W28_SIZE)
    summary = {"extent": extent(W28_START, W28_SIZE), "before_sha256": sha(before)}
    need(not pinned or summary["before_sha256"] == W28_SHA256,
         "parent: .setup_builder does not match the recorded W28 digest")
    if child is not None:
        after = flat_at(child, "child .setup_builder", W28_START, W28_SIZE)
        cursor = unchanged = 0
        for f in FRAGMENTS:
            off = f.pc - W28_START
            need(before[cursor:off] == after[cursor:off],
                 "child: W28 bytes changed outside the two decision spans")
            unchanged += off - cursor
            new_word, = struct.unpack_from("<I", after, off)
            need(jal_target(new_word, f.pc, 0, "child") == ROUTE,
                 f"child: {f.name} does not jump to the documented route")
            cursor = off + 4
        need(before[cursor:] == after[cursor:],
             "child: W28 bytes changed outside the two decision spans")
        summary.update(after_sha256=sha(after), unchanged_outside_spans=unchanged + W28_SIZE - cursor,
                       allowed_spans=[extent(f.pc, 4) for f in FRAGMENTS])
    return summary


def verify(reference, shipping, parent, *, stock=None, child=None, pinned=False):
    """Compare artifact bytes; the CLI pins the recorded W31 parent by default."""
    parent_sha, shipping_sha = sha(parent), sha(shipping)
    if pinned:
        need(parent_sha == PARENT_SHA256, "parent: W30 CODE SHA-256 does not match the pin")
        need(shipping_sha != parent_sha, "shipping: comparator duplicates the pinned parent")
    pairs = reference_pairs(Elf32(reference, "reference"))
    fragments = [decode_pair(f, pair) for f, pair in zip(FRAGMENTS, pairs)]
    comparisons = {}
    for role, image, digest in (("shipping", shipping, shipping_sha), ("parent", parent, parent_sha)):
        for f, pair in zip(FRAGMENTS, pairs):
            need(flat_at(image, role, f.pc, 4) == pair,
                 f"{role}: {f.name} differs from the independently assembled fragment")
        comparisons[role] = {"sha256": digest, "matching_fragments": 2}
    if stock is not None:
        elf = Elf32(stock, "stock ELF")
        for f, pair in zip(FRAGMENTS, pairs):
            need(elf.code_at(f.pc, 4) == pair, f"stock ELF: {f.name} differs from reference")
        comparisons["stock_elf"] = {"sha256": sha(stock), "matching_fragments": 2}

    summary = {"status": "verified", "scope": "static-fragment-comparison",
               "w31_parent_pin_checked": pinned, "reference_elf_sha256": sha(reference),
               "fragments": fragments, "comparisons": comparisons,
               "delay": verify_delay(parent, shipping, child),
               "child_provided": child is not None, "stock_elf_provided": stock is not None}
    if pinned or child is not None:
        summary["setup_builder"] = verify_w28(parent, child, pinned)
    return summary


def read_artifact(path, role):
    file = Path(path)
    try:
        info = file.stat()
        need(stat.S_ISREG(info.st_mode), f"{role}: evidence must be a local regular file")
        return file.read_bytes(), (info.st_dev, info.st_ino)
    except FileNotFoundError as exc:
        raise MissingEvidence(f"{role}: evidence file not found") from exc
    except OSError as exc:
        raise InvalidEvidence(f"{role}: unable to read evidence file") from exc


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    roles = (("reference", "W31_REFERENCE_ELF", ("--elf", "--reference-elf"), True),
             ("shipping", "W31_SHIPPING_CODE", ("--shipping", "--shipping-code"), True),
             ("parent", "W31_PARENT_CODE", ("--parent", "--parent-code"), True),
             ("stock", "W31_STOCK_ELF", ("--stock-elf",), False),
             ("child", "W31_CHILD_CODE", ("--child-code",), False))
    for role, env, flags, required in roles:
        cli.add_argument(*flags, dest=role, default=os.getenv(env),
                         help=f"{'required' if required else 'optional'}; defaults to ${env}")
    cli.add_argument("--fixture", action="store_true",
                     help="compare inert fixture files without claiming the W31 parent pin")
    args = vars(cli.parse_args(argv))
    try:
        missing = [env for role, env, _, required in roles if required and not args[role]]
        if missing:
            raise MissingEvidence("no path provided for " + ", ".join(missing))
        data, identities = {}, {}
        for role, _, _, _ in roles:
            if args[role]:
                data[role], identities[role] = read_artifact(args[role], role)
        need(identities["shipping"] != identities["parent"], "shipping and parent alias one file")
        need(identities.get("stock") != identities["reference"], "stock and reference alias one file")
        report = verify(data["reference"], data["shipping"], data["parent"],
                        stock=data.get("stock"), child=data.get("child"), pinned=not args["fixture"])
    except MissingEvidence as exc:
        print(json.dumps({"status": "missing", "reason": str(exc)}))
        return 2
    except InvalidEvidence as exc:
        print(json.dumps({"status": "invalid", "reason": str(exc)}))
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
