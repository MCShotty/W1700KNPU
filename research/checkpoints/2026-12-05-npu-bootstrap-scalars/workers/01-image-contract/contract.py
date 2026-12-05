"""Read-only W30 image contract (s1 INTERFACES.md, s2 W29 PAIR.json).

check() reads only the five explicit W30_* artifact paths below. The optional
CLI prints local measurements, not a receipt schema. No image is emitted or
executed. In particular, a linked transfer is not proof of reachability, helper
semantics, register equivalence, bootstrap execution, or loader publication.

This is a section-to-flat check, not an ELF loader. The two source windows are
fixed independently of candidate symbols, and must agree in the stock ELF,
W29, and shipping CODE. Shipping has no supplied whole-image hash here; older
experimental differences are inherited from the pinned W29, not attributed
or allowed by inferring an earlier patch list from the shipping comparator.
"""

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from struct import Struct

BASE = 0x84000000
ARENA = (0x8405C800, 0x8405D000)
W29_SHA256 = "b1db7bdaff2a5ebbee1f2fde60571fc1030878cd58df1eb3d50c1025be177713"
# The resident W29 sections, not W29's own parent or its original-form hashes.
W29_SECTIONS = (
    (".cb_ba", 2214657708, 18, "be1f58cfe0dfd446820f52e3b4c8736143cd5cf0e4c50983b36617940770b271"),
    (".cb_band0", 2214657928, 20, "7e1ac81e2866198eec27394267d811ab07ba28d235ebf8bba07ffd0167ddb9ab"),
    (".cb_force", 2214657804, 20, "fbb738eb3179bd16fcfff2bafb575ff726cb8803e28f7c3a571d22715ec93dbf"),
    (".cb_pkt", 2214657726, 18, "98c1886f2f4a2a94cb0ee3d61d1ee3fb8524e3225c065fe042818a2ae161aa0d"),
    (".cb_routes", 2214969344, 132, "1495939aef699df3a192982a4668fe9ad0b597fe0089b26e136bd5d7ee465a79"),
    (".cb_text", 2214969476, 10, "6dc62b9c8ecc762aad394934719f91065d18354e88f90fa6fb24251d26a3b1e8"),
    (".cb_txcheck", 2214656900, 48, "9e2e97cf9069aadde3cfe2c0891873e9eb4c9e1b4f6835ca012181cf7acf9b0b"),
    (".cb_txpkt", 2214656814, 18, "3e4adab5b226d0b9e3b4da02bd4a3b6339dfb587b794d049bbfe1886ca7e98e6"),
)
STATIONARY = {
    ".sc_force": ("w30_force", 0x8400DACE, 100),
    ".sc_band0": ("w30_band0", 0x8400DCC0, 26),
}
# Keep the second continuation at the third redirect, not past it.
SITES = (
    ("band", ".sc_band0", 0x8400DCC2, 0x8400DCC6),
    ("store", ".sc_force", 0x8400DAD4, 0x8400DAD8),
    ("first", ".sc_force", 0x8400DAE0, 0x8400DAE4),
    ("second", ".sc_force", 0x8400DB0A, 0x8400DB0E),
    ("third", ".sc_force", 0x8400DB0E, 0x8400DB12),
)
INJECTED = (".sc_routes", ".sc_text")
HELPERS = ("w30_band_line", "w30_flag_store", "w30_flag_read")
FILES = ("W30_ELF", "W30_STOCK_ELF", "W30_PARENT_CODE", "W30_CHILD_CODE", "W30_SHIPPING_CODE")
EHDR, PHDR, SHDR, SYM = map(Struct, ("<16sHHIIIIIHHHHHH", "<8I", "<10I", "<IIIBBH"))
PROGBITS, SYMTAB, STRTAB, NOTE, NOBITS = 1, 2, 3, 7, 8
WRITE, ALLOC, EXEC, COMPRESSED = 1, 2, 4, 0x800


class ContractError(ValueError):
    """An artifact is missing or does not satisfy the assigned image contract."""


def _need(ok, message):
    if not ok:
        raise ContractError(message)


def _sha(blob):
    return hashlib.sha256(blob).hexdigest()


def _bounds(blob, off, size, label):
    _need(0 <= off <= off + size <= len(blob), f"{label}: out of bounds")


def _code(blob, pc, size, label):
    off = pc - BASE
    _bounds(blob, off, size, label)
    return blob[off:off + size]


def _same(actual, expected, pc, label):
    if actual != expected:
        i = next((i for i, (a, b) in enumerate(zip(actual, expected)) if a != b),
                 min(len(actual), len(expected)))
        raise ContractError(f"{label}: mismatch at CODE PC 0x{pc + i:08x}")


def _disjoint(ranges, label):
    end = 0
    for lo, hi in sorted(ranges):
        _need(lo >= end, f"{label}: overlapping spans")
        end = hi


@dataclass(frozen=True)
class _Section:
    index: int
    name: str
    kind: int
    flags: int
    pc: int
    off: int
    size: int
    link: int
    entsize: int


class _Elf:
    def __init__(self, blob, label):
        self.blob, self.label = blob, label
        _bounds(blob, 0, EHDR.size, label + " ELF header")
        (ident, kind, machine, version, _, phoff, shoff, flags, ehsize,
         phentsize, phnum, shentsize, shnum, shstrndx) = EHDR.unpack_from(blob)
        _need(ident[:7] == b"\x7fELF\x01\x01\x01" and kind == 2 and machine == 243
              and version == 1 and flags in (0, 1) and ehsize == EHDR.size,
              f"{label}: expected linked little-endian ELF32 RISC-V / ILP32")
        self.loads = []
        if phnum:
            _need(phoff >= EHDR.size and phentsize == PHDR.size and phnum != 0xffff,
                  f"{label}: unsupported ELF program table")
            phsize = phnum * phentsize
            _bounds(blob, phoff, phsize, label + " program table")
            for ptype, off, vaddr, _, filesz, memsz, pflags, align in PHDR.iter_unpack(blob[phoff:phoff + phsize]):
                if ptype == 1:  # PT_LOAD
                    _bounds(blob, off, filesz, label + " PT_LOAD")
                    _need(filesz <= memsz and vaddr + memsz <= 1 << 32
                          and (align <= 1 or (align & (align - 1) == 0 and (vaddr - off) % align == 0)),
                          f"{label}: invalid PT_LOAD geometry")
                    self.loads.append((off, vaddr, filesz, pflags))
        self.has_program_table = bool(phnum)
        _need(shoff >= EHDR.size and shentsize == SHDR.size and 0 < shstrndx < shnum < 0xff00,
              f"{label}: unsupported ELF section table")
        shsize = shnum * shentsize
        _bounds(blob, shoff, shsize, label + " section table")
        rows = list(SHDR.iter_unpack(blob[shoff:shoff + shsize]))
        _need(not any(rows[0]), f"{label}: invalid null section")
        for _, stype, sflags, pc, off, size, _, _, _, _ in rows[1:]:
            if stype != NOBITS:
                _bounds(blob, off, size, label + " section contents")
            if sflags & ALLOC:
                _need(pc + size <= 1 << 32, f"{label}: section outside RV32 address space")
        name_row = rows[shstrndx]
        names = self._strings(name_row[1], name_row[4], name_row[5])
        self.sections = [
            _Section(i, self._name(names, n), t, f, pc, o, s, link, ent)
            for i, (n, t, f, pc, o, s, link, _, _, ent) in enumerate(rows)
        ]

    def _strings(self, kind, off, size):
        table = self.blob[off:off + size]
        _need(kind == STRTAB and table[:1] == table[-1:] == b"\0",
              f"{self.label}: invalid ELF string table")
        return table

    def _name(self, table, off):
        _need(off < len(table), f"{self.label}: invalid ELF string offset")
        return table[off:table.index(b"\0", off)].decode("ascii", errors="surrogateescape")

    def payload(self, section, executable):
        f = section.flags
        _need(section.kind == PROGBITS and section.size > 0 and f & ALLOC and not f & COMPRESSED
              and (not executable or (f & (EXEC | WRITE)) == EXEC),
              f"{self.label} {section.name}: not a file-backed CODE source")
        if self.has_program_table:
            _need(any(0 <= section.off - off == section.pc - va
                      and section.off - off + section.size <= size
                      and (not executable or pf & 1)  # PF_X
                      for off, va, size, pf in self.loads),
                  f"{self.label} {section.name}: inconsistent PT_LOAD mapping")
        return self.blob[section.off:section.off + section.size]

    def original_span(self, pc, size):
        # The reference need not use candidate section or symbol names.
        hits = [s for s in self.sections if s.flags & ALLOC and s.size
                and s.pc < pc + size and pc < s.pc + s.size]
        _need(len(hits) == 1 and hits[0].pc <= pc and pc + size <= hits[0].pc + hits[0].size,
              f"{self.label}: missing or ambiguous original span at 0x{pc:08x}")
        source = hits[0]
        start = pc - source.pc
        return self.payload(source, executable=False)[start:start + size]

    def symbols(self, owners):
        tables = [s for s in self.sections if s.kind == SYMTAB]
        _need(len(tables) == 1, f"{self.label}: expected one static symbol table")
        t = tables[0]
        _need(t.entsize == SYM.size and t.size >= SYM.size and t.size % SYM.size == 0
              and 0 < t.link < len(self.sections), f"{self.label}: invalid symbol table")
        st = self.sections[t.link]
        strings = self._strings(st.kind, st.off, st.size)
        found = {}
        for n, pc, size, info, _, ndx in SYM.iter_unpack(self.blob[t.off:t.off + t.size]):
            name = self._name(strings, n)
            if name not in owners:
                continue
            s = owners[name]
            _need(name not in found and ndx == s.index and info >> 4 in (1, 2)
                  and info & 15 in (0, 2) and pc % 2 == size % 2 == 0 and size > 0
                  and s.pc <= pc < pc + size <= s.pc + s.size,
                  f"{self.label}: invalid or ambiguous function symbol {name}")
            found[name] = (pc, size)
        _need(found.keys() == owners.keys(), f"{self.label}: missing symbols {sorted(owners.keys() - found.keys())}")
        for s in set(owners.values()):
            _disjoint(((found[n][0], sum(found[n])) for n in owners if owners[n] == s), s.name + " functions")
        return found


def _instructions(pc, blob):
    # Width decoding only. Original instruction semantics are not emulated.
    off = 0
    while off < len(blob):
        _need(off + 2 <= len(blob), f"truncated instruction at CODE PC 0x{pc + off:08x}")
        half = int.from_bytes(blob[off:off + 2], "little")
        width = 2 if half & 3 != 3 else 4
        _need(half & 31 != 31 and off + width <= len(blob),
              f"invalid RV32IMAC instruction extent at CODE PC 0x{pc + off:08x}")
        yield pc + off, width, int.from_bytes(blob[off:off + width], "little")
        off += width


def _sign(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def _jal_target(pc, word):
    imm = ((word >> 31) << 20) | (word & 0xff000) | (((word >> 20) & 1) << 11) | (((word >> 21) & 0x3ff) << 1)
    return (pc + _sign(imm, 21)) & 0xffffffff


def _jal_x0(pc, word):
    return _jal_target(pc, word) if word & 0xfff == 0x06f else None


def _transfer(insns, i):
    """In an RV32IMAC adapter: (link rd, target), or None for non-transfers.

    A branch, system instruction or unresolved jump has no proven target.
    Register jumps are resolved only from an adjacent matching AUIPC or LUI;
    callers must also rule out intervening control flow into that pair.
    """
    pc, width, word = insns[i]
    if width == 4:
        op = word & 0x7f
        if op == 0x6f:  # JAL
            return (word >> 7) & 31, _jal_target(pc, word)
        if op in (0x63, 0x73):
            return None, None
        if op != 0x67:
            return None
        if word & 0x7000:  # JALR requires funct3 == 0
            return None, None
        rd, rs1, imm = (word >> 7) & 31, (word >> 15) & 31, _sign(word >> 20, 12)
    else:
        op = word & 0xe003
        if op in (0x2001, 0xa001):  # RV32 C.JAL / C.J
            imm = (((word >> 12) & 1) << 11) | (((word >> 11) & 1) << 4) \
                | (((word >> 9) & 3) << 8) | (((word >> 8) & 1) << 10) \
                | (((word >> 7) & 1) << 6) | (((word >> 6) & 1) << 7) \
                | (((word >> 3) & 7) << 1) | (((word >> 2) & 1) << 5)
            return int(op == 0x2001), (pc + _sign(imm, 12)) & 0xffffffff
        if op in (0xc001, 0xe001):  # C.BEQZ / C.BNEZ
            return None, None
        if word & 0xf07f not in (0x8002, 0x9002):
            return None
        rd, rs1, imm = (word >> 12) & 1, (word >> 7) & 31, 0  # C.JR / C.JALR
    if i and rs1:
        hi_pc, hi_width, hi = insns[i - 1]
        op = hi & 0x7f
        if hi_width == 4 and hi_pc + 4 == pc and (hi >> 7) & 31 == rs1 and op in (0x17, 0x37):
            base = hi_pc if op == 0x17 else 0
            return rd, (base + (hi & 0xfffff000) + imm) & 0xfffffffe
    return rd, None


def _native_tail(insns):
    jump = _transfer(insns, len(insns) - 1) if insns else None
    return jump[1] if jump is not None and jump[0] == 0 else None


def _verify(elf_blob, stock_blob, w29, child, shipping):
    """Structural core; the actual-input entry point also pins W29 provenance."""
    _need(len(w29) == len(child) == len(shipping) <= (1 << 32) - BASE,
          "flat CODE images must have one equal RV32 extent")
    lo, hi = ARENA
    for role, image in (("W29", w29), ("shipping", shipping)):
        _same(_code(image, lo, hi - lo, role + " reservation"), bytes(hi - lo), lo,
              role + " reservation must originally be zero")
    _need(w29 != shipping, "shipping comparator is identical to W29")
    elf, stock = _Elf(elf_blob, "candidate ELF"), _Elf(stock_blob, "original ELF")
    names = set(STATIONARY).union(INJECTED)
    sections = {}
    for s in elf.sections:
        if s.name in names:
            _need(s.name not in sections, f"candidate ELF: duplicate section {s.name}")
            sections[s.name] = s
        elif s.size and s.flags & ALLOC:
            # Non-executable ELF notes are metadata, not flat CODE sources.
            _need(s.kind == NOTE and not s.flags & (EXEC | WRITE),
                  f"candidate ELF: unexpected allocated section {s.name}")
    _need(sections.keys() == names, f"candidate ELF: missing sections {sorted(names - sections.keys())}")
    _disjoint(((s.pc, s.pc + s.size) for s in sections.values()), "candidate CODE sections")
    _disjoint(((s.off, s.off + s.size) for s in sections.values()), "candidate ELF file spans")
    payloads = {}
    for name, s in sections.items():
        _need(s.pc % 2 == s.size % 2 == 0, f"{name}: expected halfword-aligned code")
        if name in STATIONARY:
            _need((s.pc, s.size) == STATIONARY[name][1:], f"{name}: wrong stationary extent")
        else:
            _need(lo <= s.pc < s.pc + s.size <= hi, f"{name}: outside fixed reservation")
        payloads[name] = elf.payload(s, executable=True)
        _same(_code(child, s.pc, s.size, name), payloads[name], s.pc, name + " ELF/flat binding")

    routes = {role: f"w30_{role}_route" for role, _, _, _ in SITES}
    owners = {sym: sections[name] for name, (sym, _, _) in STATIONARY.items()}
    owners.update((sym, sections[".sc_routes"]) for sym in routes.values())
    owners.update((sym, sections[".sc_text"]) for sym in HELPERS)
    syms = elf.symbols(owners)
    originals, widths = {}, {}
    for name, (sym, pc, size) in STATIONARY.items():
        _need(syms[sym] == (pc, size), f"{sym}: wrong stationary symbol extent")
        original = originals[name] = stock.original_span(pc, size)
        for role, image in (("W29", w29), ("shipping", shipping)):
            _same(_code(image, pc, size, role + " original span"), original, pc, f"{role} original span {name}")
        widths[name] = {addr: width for addr, width, _ in _instructions(pc, original)}

    writes = [(sections[name].pc, payloads[name]) for name in INJECTED]
    redirects = {}
    for role, name, pc, resume in SITES:
        _need(widths[name].get(pc) == 4 and resume in widths[name],
              f"{role}: redirect is not one original four-byte instruction")
        off = pc - sections[name].pc
        word = payloads[name][off:off + 4]
        route_pc, route_size = syms[routes[role]]
        _need(word != originals[name][off:off + 4] and _jal_x0(pc, int.from_bytes(word, "little")) == route_pc,
              f"{role}: redirect is not a replacement JAL x0 to its route")
        r = route_pc - sections[".sc_routes"].pc
        target = _native_tail(list(_instructions(route_pc, payloads[".sc_routes"][r:r + route_size])))
        _need(target == resume, f"{role}: route tail does not return to 0x{resume:08x}")
        redirects[role] = {"site_pc": pc, "route_pc": route_pc, "resume_pc": target}
        writes.append((pc, word))

    # Account for every byte, including both image ends, old W29 sections,
    # original bytes between/after the five sites, and every reservation hole.
    # Padding *inside* the two injected sections is part of the linked payload.
    cursor = delta = 0
    for pc, linked in sorted(writes):
        off = pc - BASE
        end = off + len(linked)
        _need(cursor <= off < end <= len(child), "overlapping or out-of-bounds CODE writes")
        _same(child[cursor:off], w29[cursor:off], BASE + cursor, "outside linked writes")
        _same(child[off:end], linked, pc, "linked write")
        delta += sum(a != b for a, b in zip(w29[off:end], child[off:end]))
        cursor = end
    _same(child[cursor:], w29[cursor:], BASE + cursor, "outside linked writes")

    # W29 == shipping on all write spans by the checks above. Thus the exact
    # inherited differences and exact new differences are disjoint, not just
    # equal in count to some receipt's proposed mask.
    old = sum(a != b for a, b in zip(shipping, w29))
    total = sum(a != b for a, b in zip(shipping, child))
    _need(total == old + delta, "shipping difference does not decompose into inherited and new bytes")
    return {
        "code_bytes": len(child),
        "code_sha256": {"w29": _sha(w29), "candidate": _sha(child), "shipping": _sha(shipping)},
        "elf_sha256": {"candidate": _sha(elf_blob), "original": _sha(stock_blob)},
        "different_bytes": {"w29_to_candidate": delta, "shipping_to_w29": old, "shipping_to_candidate": total},
        "original_spans": {name: {"pc": STATIONARY[name][1], "bytes": len(data), "sha256": _sha(data)}
                           for name, data in originals.items()},
        "linked_sections": {name: {"pc": s.pc, "bytes": s.size, "sha256": _sha(payloads[name])}
                            for name, s in sections.items()},
        "linked_symbols": {name: {"pc": pc, "bytes": size} for name, (pc, size) in syms.items()},
        "reservation_hole_bytes": hi - lo - sum(sections[name].size for name in INJECTED),
        "redirects": redirects,
    }


def _read_inputs():
    missing = [key for key in FILES if not os.environ.get(key)]
    _need(not missing, "missing artifact environment: " + ", ".join(missing))
    inputs = []
    for key in FILES:
        try:
            inputs.append(Path(os.environ[key]).read_bytes())
        except OSError as exc:
            raise ContractError(f"cannot read local {key}: {exc.strerror}") from exc
    w29 = inputs[2]
    _need(_sha(w29) == W29_SHA256, "W29 flat CODE SHA-256 does not match the checked ancestor")
    for name, pc, size, expected in W29_SECTIONS:
        _need(_sha(_code(w29, pc, size, name)) == expected, f"W29 resident section digest mismatch: {name}")
    return inputs


def check():
    """Verify the base image contract on the actual files; see actual.check for receipt binding."""
    return _verify(*_read_inputs())


if __name__ == "__main__":
    try:
        print(json.dumps(check(), indent=2, sort_keys=True))
    except ContractError as error:
        raise SystemExit(str(error)) from error
