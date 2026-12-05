"""Read-only W26 contract for an RV32 section image and two flat CODE files.

Addresses in this module are linked VMAs, not ELF offsets or device addresses.
The original .w26.* proposal and the recorded W26 build are distinct profiles.
Only validated sections, never program-header padding, authorize CODE overlays.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping
from dataclasses import asdict, dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
from types import MappingProxyType


class ContractError(ValueError):
    """An input is malformed or violates the W26 contract."""


W25_CODE_SHA256 = "f1ea9aed72bee4f767030946a6c186f931f7e63993d513aff55117c226d150a1"  # s5 build.code
WINDOW_START, WINDOW_END = 0x84059000, 0x84059800
BOOT_ENTRY, REINIT_ENTRY = 0x84004E76, 0x84004E1C
ELF_ENTRY = 0x84004ED2  # proposed ELF metadata, not a public entry
MAX_ELF_BYTES = 2 * 1024 * 1024
MAX_CODE_BYTES = 64 * 1024 * 1024

_U32_END = 1 << 32
_EH = struct.Struct("<16sHHIIIIIHHHHHH")
_SH = struct.Struct("<10I")
_PH = struct.Struct("<8I")
_SYM = struct.Struct("<IIIBBH")
_ALLOC, _RX = 2, 6  # SHF_ALLOC, SHF_ALLOC | SHF_EXECINSTR
_MAX_SECTIONS, _MAX_SYMBOLS, _MAX_NAME = 64, 4096, 127


@dataclass(frozen=True)
class _Hook:
    tag: str
    site: int
    join: int
    adapter: int
    old_sh: bytes
    pointer_reg: int
    count_reg: int | None
    loop: str

    @property
    def hook_name(self) -> str:
        return f".w26.hook.{self.tag}"

    @property
    def adapter_name(self) -> str:
        return f".w26.adapter.{self.tag}"


# Site, register operands and rejoin come from s1/s2/s3. Adapter addresses are proposed.
_HOOKS = (
    _Hook("boot_aux", 0x84004ED2, 0x84004EDE, 0x84059000, b"\x23\x10\xf5\x00", 10, 14, "index"),
    _Hook("boot_regular", 0x84004EF6, 0x84004F02, 0x84059040, b"\x23\x10\xf5\x00", 10, 14, "index"),
    _Hook("boot_scratch", 0x84004F1E, 0x84004F28, 0x84059080, b"\x23\x90\x07\x00", 15, None, "zero"),
    _Hook("reinit_aux", 0x84004E42, 0x84004E4E, 0x840590C0, b"\x23\x10\xf7\x00", 14, 13, "index"),
)
_LOOPS = {"index": (0x84059100, 0x84059400), "zero": (0x84059400, WINDOW_END)}
LOOP_SECTIONS = tuple(f".w26.loop.{key}" for key in _LOOPS)


@dataclass(frozen=True)
class _Region:
    vma: int
    max_size: int
    symbol: str
    fixed: bool


_REGIONS: dict[str, _Region] = {}
for _h in _HOOKS:
    _REGIONS[_h.hook_name] = _Region(_h.site, 4, f"w26_hook_{_h.tag}", True)
    _REGIONS[_h.adapter_name] = _Region(_h.adapter, 32, f"w26_adapter_{_h.tag}", True)
for _key, (_lo, _hi) in _LOOPS.items():
    _REGIONS[f".w26.loop.{_key}"] = _Region(_lo, _hi - _lo, f"w26_loop_{_key}", False)


# Recorded W26, distinct from the independent .w26.* fixture layout above.
# s7/s11 give these offsets/extents; s18/s19 specify the route source/link.
ACTUAL_CODE_BASE = 0x84000000  # s17 cohorts.*.pre.code.base
ACTUAL_CODE_BYTES = 1099244


@dataclass(frozen=True)
class ActualPins:
    elf_sha256: str
    parent_code_sha256: str
    child_code_sha256: str
    section_sha256: Mapping[str, str]


ACTUAL_PINS = ActualPins(
    "afe307b5d65109b50c9ddd5447b297a2fc264c87fe5d0eef0aa6d00e210976f8",
    W25_CODE_SHA256,
    "633ffee99d979972924b0df35c8d41af48395c3f19cc79b1301bbed55740d91a",
    MappingProxyType({
        ".hook_reset": "cff6f566adc3930b15aa25eb8c4851862fe37460c12b6d0e7c739bda1c66ea68",
        ".hook_small": "a0e2daf9503bc5319f09e72a09a4be7b9cc6e7a092dae77e667d829729cca8eb",
        ".hook_regular": "9ee5f8c9b8a2deae611a3f9f08c9739cf6fd58d30ede45f97527828b3bf2d355",
        ".hook_zero": "7dc3134822239f261c70a7b17ba81c73699a183014a557191686b0ecd0e66f93",
        ".pool_routes": "91dd3685828f81687d846768c913fa45608691c82d2184cd17800948f3120c06",
        ".pool_text": "001831d8e6adb3c6344908edc69e8742e57d0b4365eb5c21fb7fed3f2939db73",
    }),
)


@dataclass(frozen=True)
class _PoolSpec:
    key: str
    native: _Hook
    vma: int
    size: int
    halfwords: int
    callee: str

    @property
    def section(self) -> str:
        return f".hook_{self.key}"

    @property
    def symbol(self) -> str:
        return f"w26_{self.key}_route"


_POOL_SPECS = (
    _PoolSpec("small", _HOOKS[0], 0x84059000, 160, 0x4000, "w26_index_fill"),
    _PoolSpec("regular", _HOOKS[1], 0x840590A0, 160, 0x7000, "w26_index_fill"),
    _PoolSpec("zero", _HOOKS[2], 0x84059140, 160, 0x7000, "w26_zero_fill"),
    _PoolSpec("reset", _HOOKS[3], 0x840591E0, 164, 0x4000, "w26_index_fill"),
)
_ACTUAL_REGIONS = {
    p.section: _Region(p.native.site, 4, f"w26_{p.key}_hook", True) for p in _POOL_SPECS
}
_ACTUAL_REGIONS.update({
    ".pool_routes": _Region(WINDOW_START, 644, "", True),
    ".pool_text": _Region(0x84059284, 58, "", True),
})


# Exact byte anchors derived from s2/s3's instruction listings, not from raw dumps.
# The decode checks below cover the control-transfer instructions between anchors.
_NATIVE_BYTES = tuple((name, pc, bytes.fromhex(hex_bytes)) for name, pc, hex_bytes in (
    ("boot public entry", BOOT_ENTRY, "f147"),
    ("boot frame and getter 0x8a argument", 0x84004EAE, "4111 1305a008"),
    ("boot save ra", 0x84004EBC, "06c6"),
    ("boot save s0", 0x84004EC6, "22c4"),
    ("boot auxiliary publication and bound", 0x84004ECA, "23a0a17e 8147 1167"),
    ("boot auxiliary old loop tail", 0x84004ED6, "8507 0905 e39ce7fe"),
    ("boot auxiliary join and cursor clears", 0x84004EDE, "4945 97d78fba 239207cc 239c017c"),
    ("boot regular publication and bound", 0x84004EEE, "23aea17c 8147 1d67"),
    ("boot regular old loop tail", 0x84004EFA, "8507 0905 e39ce7fe"),
    ("boot regular join and resident wait entry", 0x84004F02, "17f48fba 1304a479 1c40 99e7 13054006"),
    ("boot resident wait recheck and scratch extent", 0x84004F16, "1c40 fddb 3967 3e97"),
    ("boot scratch old loop tail", 0x84004F22, "8907 e31df7fe"),
    ("boot scratch join and getter 0x1d argument", 0x84004F28, "7545"),
    ("boot restore and final publication/clears", 0x84004F2C,
     "b240 2244 97d78fba 23a8a7c8 97d78fba 239e07c6 2396017e 0145 4101"),
    ("reinit public entry and acquire A argument", REINIT_ENTRY, "4111 17d58fba 1305a5d8 06c6"),
    ("reinit acquire B argument", 0x84004E2C, "17d58fba 130505d7"),
    ("reinit auxiliary load and bound", 0x84004E38, "9387017e 9843 9166 8147"),
    ("reinit old loop tail", 0x84004E46, "8507 0907 e39cd7fe"),
    ("reinit join, release A argument and cursor clears", 0x84004E4E,
     "17d58fba 1305a5d5 97d78fba 239707d4 239c017c"),
    ("reinit restore and release B argument", 0x84004E66, "b240 17d58fba 130545d3 4101"),
))
_NATIVE_EDGES = (  # name, PC, target, rd, width
    ("boot getter 0x8a", 0x84004EC8, 0x84005200, 1, 2),
    ("boot getter 0x12", 0x84004EEC, 0x84005200, 1, 2),
    ("boot wait call", 0x84004F12, 0x8400420A, 1, 4),
    ("boot getter 0x1d", 0x84004F2A, 0x84005200, 1, 2),
    ("reinit acquire A", 0x84004E28, 0x840064B4, 1, 4),
    ("reinit acquire B", 0x84004E34, 0x840064B4, 1, 4),
    ("reinit release A", 0x84004E62, 0x8400651C, 1, 4),
    ("reinit release B tail", 0x84004E72, 0x8400651C, 0, 4),
)


@dataclass(frozen=True)
class LinkedSection:
    name: str
    file_offset: int
    vma: int
    payload: bytes

    @property
    def size(self) -> int:
        return len(self.payload)


@dataclass(frozen=True)
class LinkedImage:
    file_bytes: int
    sha256: str
    entry: int
    sections: tuple[LinkedSection, ...]
    loop_bodies_pinned: bool


@dataclass(frozen=True)
class FunctionExtent:
    name: str
    section: str
    vma: int
    size: int


@dataclass(frozen=True)
class PoolRoute:
    key: str
    site: int
    route_vma: int
    call_pc: int
    callee: str
    callee_vma: int
    join_pc: int
    join: int
    halfwords: int


@dataclass(frozen=True)
class ActualLinkedImage(LinkedImage):
    functions: tuple[FunctionExtent, ...]
    routes: tuple[PoolRoute, ...]


# Both functions partition .pool_text; the four route symbols partition .pool_routes.
_ACTUAL_FUNCTIONS = (
    *(FunctionExtent(_ACTUAL_REGIONS[p.section].symbol, p.section, p.native.site, 4) for p in _POOL_SPECS),
    *(FunctionExtent(p.symbol, ".pool_routes", p.vma, p.size) for p in _POOL_SPECS),
    FunctionExtent("w26_index_fill", ".pool_text", 0x84059284, 28),
    FunctionExtent("w26_zero_fill", ".pool_text", 0x840592A0, 30),
)


@dataclass(frozen=True)
class ChangedRun:
    code_offset: int
    vma: int
    size: int


@dataclass(frozen=True)
class SectionDelta:
    name: str
    file_offset: int
    vma: int
    code_offset: int
    section_bytes: int
    changed_bytes: int
    changed_runs: tuple[ChangedRun, ...]


@dataclass(frozen=True)
class ValidationReport:
    elf_file_bytes: int
    elf_sha256: str
    elf_entry: int
    code_base: int
    code_file_bytes: int
    parent_code_sha256: str
    child_code_sha256: str
    linked_section_bytes: int
    changed_bytes: int
    loop_bodies_pinned: bool
    sections: tuple[SectionDelta, ...]


@dataclass(frozen=True)
class ActualValidationReport:
    delta: ValidationReport
    functions: tuple[FunctionExtent, ...]
    routes: tuple[PoolRoute, ...]

    @property
    def hook_bytes(self) -> int:
        return sum(s.section_bytes for s in self.delta.sections if s.name.startswith(".hook_"))

    @property
    def route_bytes(self) -> int:
        return next(s.section_bytes for s in self.delta.sections if s.name == ".pool_routes")

    @property
    def c_body_bytes(self) -> int:
        return next(s.section_bytes for s in self.delta.sections if s.name == ".pool_text")


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise ContractError(message)


def _blob(data: bytes, cap: int, label: str) -> None:
    _need(type(data) is bytes and 0 < len(data) <= cap, f"{label}: expected nonempty bytes, max {cap}")


def _end(start: int, size: int, limit: int, label: str) -> int:
    _need(0 <= start <= limit and 0 <= size <= limit - start, f"{label}: range out of bounds")
    return start + size


def _no_overlap(ranges: list[tuple[int, int, str]], label: str) -> None:
    last, previous = 0, "start"
    for lo, hi, name in sorted(ranges):
        _need(lo >= last, f"{label}: {name} overlaps {previous}")
        last, previous = hi, name


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _pin(value: str, label: str) -> None:
    _need(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
          f"{label}: expected lowercase SHA-256 hex")


def _pc(pc: int) -> bool:
    return type(pc) is int and 0 <= pc < _U32_END and pc % 2 == 0


def _signed(value: int, bits: int) -> int:
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def decode_jal(pc: int, data: bytes) -> tuple[int, int]:
    """Decode exactly one little-endian JAL as (rd, target VMA); no wraparound."""
    _need(_pc(pc) and pc + 4 <= _U32_END, "JAL: invalid PC or instruction extent")
    _need(type(data) is bytes and len(data) == 4, "JAL: expected exactly four bytes")
    word, = struct.unpack("<I", data)
    _need(word & 0x7F == 0x6F, "JAL: wrong opcode")
    imm = (((word >> 31) & 1) << 20 | ((word >> 21) & 0x3FF) << 1
           | ((word >> 20) & 1) << 11 | ((word >> 12) & 0xFF) << 12)
    target = pc + _signed(imm, 21)
    _need(_pc(target), "JAL: target leaves RV32 VMA space")
    return (word >> 7) & 31, target


def _decode_cjal(pc: int, data: bytes) -> tuple[int, int]:
    _need(_pc(pc) and len(data) == 2, "C.JAL: invalid PC or width")
    word, = struct.unpack("<H", data)
    _need(word & 0xE003 == 0x2001, "C.JAL: wrong RV32 compressed opcode")
    imm = (((word >> 12) & 1) << 11 | ((word >> 11) & 1) << 4
           | ((word >> 9) & 3) << 8 | ((word >> 8) & 1) << 10
           | ((word >> 7) & 1) << 6 | ((word >> 6) & 1) << 7
           | ((word >> 3) & 7) << 1 | ((word >> 2) & 1) << 5)
    target = pc + _signed(imm, 12)
    _need(_pc(target), "C.JAL: target leaves RV32 VMA space")
    return 1, target


def _edge(data: bytes, pc: int, rd: int, target: int, label: str, width: int = 4) -> None:
    where = f"{label} at {pc:#010x}"
    try:
        got_rd, got_target = (decode_jal if width == 4 else _decode_cjal)(pc, data)
    except ContractError as error:
        raise ContractError(f"{where}: {error}") from None
    _need((got_rd, got_target) == (rd, target),
          f"{where}: expected rd=x{rd}, target={target:#010x}; got rd=x{got_rd}, target={got_target:#010x}")


@dataclass(frozen=True)
class _Shdr:
    name: int
    kind: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int
    info: int
    align: int
    entsize: int


def _string_table(elf: bytes, sh: _Shdr, label: str) -> bytes:
    _need(sh.kind == 3 and sh.size > 0, f"{label}: missing string table")
    data = elf[sh.offset:_end(sh.offset, sh.size, len(elf), label)]
    _need(data[0] == data[-1] == 0, f"{label}: missing boundary NUL")
    return data


def _string(table: bytes, start: int, label: str) -> str:
    stop = table.find(b"\0", start, min(len(table), start + _MAX_NAME + 1))
    _need(0 <= start < len(table) and stop >= start, f"{label}: invalid or oversized name")
    try:
        return table[start:stop].decode("ascii")
    except UnicodeDecodeError:
        raise ContractError(f"{label}: non-ASCII name") from None


def _metadata(name: str, sh: _Shdr) -> None:
    _need(sh.addr == 0 and sh.size > 0, f"{name}: invalid nonallocated extent")
    if name == ".symtab":
        _need(sh.kind == 2 and sh.flags == 0 and sh.entsize == _SYM.size, "invalid .symtab header")
        return  # sh_link, sh_info and entries verified separately
    _need(sh.link == sh.info == 0, f"{name}: unexpected link or info")
    if name in (".strtab", ".shstrtab"):
        _need((sh.kind, sh.flags, sh.entsize) == (3, 0, 0), f"{name}: invalid string table header")
    elif name == ".riscv.attributes":
        _need((sh.kind, sh.flags, sh.entsize) == (0x70000003, 0, 0), "invalid RISC-V attributes header")
    elif name == ".comment":
        _need(sh.kind == 1 and sh.flags in (0, 0x30) and sh.entsize in (0, 1), "invalid .comment header")
    else:
        raise ContractError(f"unexpected nonallocated section {name}")


def _symbols(elf: bytes, headers: tuple[_Shdr, ...], indices: dict[str, int],
             functions: tuple[FunctionExtent, ...]) -> None:
    _need(".symtab" in indices and ".strtab" in indices, "missing .symtab or .strtab")
    sym = headers[indices[".symtab"]]
    _need(sym.link == indices[".strtab"], ".symtab: wrong linked string table")
    strings = _string_table(elf, headers[sym.link], ".strtab")
    count, rem = divmod(sym.size, _SYM.size)
    _need(rem == 0 and 1 <= sym.info <= count <= _MAX_SYMBOLS, ".symtab: invalid extent or local count")
    _need(elf[sym.offset:sym.offset + _SYM.size] == bytes(_SYM.size), ".symtab: non-null first entry")
    expected = {f.name: f for f in functions}
    seen = set()
    for i in range(1, count):
        name_at, value, size, info, other, ndx = _SYM.unpack_from(elf, sym.offset + i * _SYM.size)
        name = _string(strings, name_at, ".symtab")
        _need((info >> 4 == 0) == (i < sym.info), ".symtab: inconsistent local ordering")
        _need(0 < ndx < len(headers) or ndx == 0xFFF1, ".symtab: undefined or unsupported symbol index")
        if name in expected:
            f = expected[name]
            _need(name not in seen and ndx == indices[f.section], f"{name}: duplicate or wrong section")
            sh = headers[ndx]
            whole = f.vma == sh.addr and f.size == sh.size
            extent = "covering its whole section" if whole else "at its recorded extent"
            _need((info, other, value, size) == (0x12, 0, f.vma, f.size)
                  and sh.addr <= value < value + size <= sh.addr + sh.size,
                  f"{name}: expected a global function {extent}")
            seen.add(name)
    _need(seen == expected.keys(), "missing W26 function symbol(s)")


def _segments(elf: bytes, phoff: int, phnum: int, sections: list[LinkedSection]) -> None:
    if phnum == 0:
        return  # section-only container; this library is not a program loader
    for i, sec in enumerate(sections):
        kind, offset, vma, lma, filesz, memsz, flags, align = _PH.unpack_from(elf, phoff + i * _PH.size)
        _need((kind, offset, vma, lma, filesz, memsz, flags) ==
              (1, sec.file_offset, sec.vma, sec.vma, sec.size, sec.size, 5),
              f"{sec.name}: PT_LOAD does not exactly describe the section")
        _need(align in (0, 1) or (align & (align - 1) == 0 and offset % align == vma % align),
              f"{sec.name}: invalid PT_LOAD alignment")


def _pool_segments(elf: bytes, phoff: int, phnum: int, sections: list[LinkedSection],
                   metadata: dict[str, _Shdr], shoff: int, shsize: int) -> None:
    # LLD may coalesce nearby/distant RX sections into one LOAD. Check the
    # mapping, not the count or a presumed page layout; holes are never overlays.
    if not phnum:
        return
    phsize = phnum * _PH.size
    phend = phoff + phsize
    load_file, load_vma, mapped, metadata_types = [], [], set(), set()
    not_loadable = [(s.offset, s.offset + s.size) for s in metadata.values()]
    not_loadable.append((shoff, shoff + shsize))
    for i in range(phnum):
        kind, off, vma, lma, filesz, memsz, flags, align = _PH.unpack_from(elf, phoff + i * _PH.size)
        name = f"program header {i}"
        end = _end(off, filesz, len(elf), name)
        top = _end(vma, memsz, _U32_END, name)
        _end(lma, memsz, _U32_END, name)
        _need(align == 0 or align & (align - 1) == 0, f"{name}: invalid alignment")
        if kind == 1:  # PT_LOAD
            _need(flags in (4, 5) and filesz == memsz > 0 and lma == vma and
                  (align <= 1 or off % align == vma % align), f"{name}: invalid PT_LOAD")
            if flags == 4:
                _need(off == 0 and end <= phend, f"{name}: unexpected read-only PT_LOAD")
            else:
                covered = [s for s in sections if off <= s.file_offset and s.file_offset + s.size <= end]
                _need(bool(covered) and all(
                    s.vma == vma + s.file_offset - off and s.name not in mapped for s in covered
                ), f"{name}: PT_LOAD does not map the linked sections")
                _need(end == max(s.file_offset + s.size for s in covered) and
                      all(end <= lo or hi <= off for lo, hi in not_loadable),
                      f"{name}: PT_LOAD extends beyond executable sections or into metadata")
                mapped.update(s.name for s in covered)
            load_file.append((off, end, name))
            load_vma.append((vma, top, name))
            continue
        _need(kind not in metadata_types, f"{name}: duplicate segment type")
        metadata_types.add(kind)
        if kind == 6:  # PT_PHDR
            _need((off, filesz, memsz, flags) == (phoff, phsize, phsize, 4) and lma == vma,
                  f"{name}: invalid PT_PHDR")
        elif kind == 0x6474E551:  # PT_GNU_STACK, no file payload
            _need((off, vma, lma, filesz, memsz, flags) == (0, 0, 0, 0, 0, 6),
                  f"{name}: invalid PT_GNU_STACK")
        elif kind == 0x70000003:  # PT_RISCV_ATTRIBUTES
            sh = metadata.get(".riscv.attributes")
            _need(sh is not None and (off, filesz, vma, lma) == (sh.offset, sh.size, 0, 0) and
                  memsz in (0, filesz) and flags in (0, 4), f"{name}: invalid RISC-V attributes segment")
        else:
            raise ContractError(f"{name}: unexpected segment type {kind:#x}")
    _no_overlap(load_file, "PT_LOAD file ranges")
    _no_overlap(load_vma, "PT_LOAD VMA ranges")
    _need(mapped == {s.name for s in sections}, "PT_LOAD mappings do not cover every allocated section")


def _adapter_edges(by_name: dict[str, LinkedSection]) -> None:
    for hook in _HOOKS:
        _edge(by_name[hook.hook_name].payload, hook.site, 0, hook.adapter, hook.hook_name)
        code = by_name[hook.adapter_name].payload
        ptr = (hook.pointer_reg << 15) | 0x513  # addi a0, pointer_reg, 0
        count = (0x000075B7 if hook.count_reg is None else  # lui a1,0x7 for scratch
                 (hook.count_reg << 15) | 0x593)  # addi a1, count_reg, 0
        _need(code[:16] == struct.pack("<4I", 0xFF010113, 0x00112623, ptr, count),
              f"{hook.adapter_name}: wrong frame or loop arguments")
        _edge(code[16:20], hook.adapter + 16, 1, _LOOPS[hook.loop][0], f"{hook.adapter_name} C call")
        _need(code[20:28] == struct.pack("<2I", 0x00C12083, 0x01010113),
              f"{hook.adapter_name}: wrong frame restore")
        _edge(code[28:32], hook.adapter + 28, 0, hook.join, f"{hook.adapter_name} native join")


def _iword(rd: int, rs1: int, imm: int, *, opcode: int = 0x13, funct3: int = 0) -> int:
    return (imm & 0xFFF) << 20 | rs1 << 15 | funct3 << 12 | rd << 7 | opcode


def _sw_sp(rs2: int, offset: int) -> int:
    return (offset >> 5) << 25 | rs2 << 20 | 0x12023 | (offset & 31) << 7


def _lw_sp(rd: int, offset: int) -> int:
    return _iword(rd, 2, offset, opcode=3, funct3=2)


def _words(words: tuple[int, ...]) -> bytes:
    return struct.pack(f"<{len(words)}I", *words)


# The s18 .option norvc/.option norelax templates, not a general disassembler.
_SAVED = (1, 5, 6, 7, 28, 29, 30, 31, *range(10, 18))
_SAVE = (_iword(2, 2, -64), *(_sw_sp(reg, 4 * i) for i, reg in enumerate(_SAVED)))
_RESTORE = (*(_lw_sp(reg, 4 * i) for i, reg in enumerate(_SAVED)), _iword(2, 2, 64))


def _actual_edges(by_name: dict[str, LinkedSection]) -> tuple[PoolRoute, ...]:
    text = {f.name: f.vma for f in _ACTUAL_FUNCTIONS if f.section == ".pool_text"}
    route_section = by_name[".pool_routes"]
    routes = []
    for p in _POOL_SPECS:
        h = p.native
        _edge(by_name[p.section].payload, h.site, 0, p.vma, p.section)
        start = p.vma - route_section.vma
        payload = route_section.payload[start:start + p.size]
        if p.key == "zero":
            args = (_iword(10, 15, 0), 0x40F705B3, _iword(11, 11, 1, funct3=5))
            post = (_sw_sp(10, 52),)
        elif p.key == "reset":
            args = (_iword(10, 14, 0), _iword(11, 13, 0))
            post = (_sw_sp(10, 48), _lw_sp(5, 44), _sw_sp(5, 52))
        else:
            args = (_iword(11, 14, 0),)
            post = (_sw_sp(10, 32), _lw_sp(5, 48), _sw_sp(5, 52))
        before, after = _words(_SAVE + args), _words(post + _RESTORE)
        call_off, join_off = len(before), len(payload) - 4
        _need(payload[:call_off] == before, f"{p.symbol}: wrong saved frame or C arguments")
        _edge(payload[call_off:call_off + 4], p.vma + call_off, 1, text[p.callee], f"{p.symbol} C call")
        _need(payload[call_off + 4:join_off] == after, f"{p.symbol}: wrong register recovery or frame restore")
        _edge(payload[join_off:], p.vma + join_off, 0, h.join, f"{p.symbol} native join")
        routes.append(PoolRoute(p.key, h.site, p.vma, p.vma + call_off, p.callee, text[p.callee],
                                p.vma + join_off, h.join, p.halfwords))
    return tuple(routes)


def _parse_elf(elf: bytes, *, actual: bool) -> LinkedImage:
    regions = _ACTUAL_REGIONS if actual else _REGIONS
    _blob(elf, MAX_ELF_BYTES, "ELF")
    _end(0, _EH.size, len(elf), "ELF header")
    (ident, kind, machine, version, entry, phoff, shoff, flags, ehsize, phentsize, phnum,
     shentsize, shnum, shstrndx) = _EH.unpack_from(elf)
    _need(ident == b"\x7fELF\x01\x01\x01" + b"\0" * 9 and (kind, machine, version, ehsize, flags) ==
          (2, 243, 1, _EH.size, 1), "expected a little-endian RV32C ILP32 ET_EXEC ELF")
    _need(entry == ELF_ENTRY, "wrong W26 ELF entry")
    _need(shentsize == _SH.size and 0 < shstrndx < shnum <= _MAX_SECTIONS
          and shoff >= _EH.size and shoff % 4 == 0, "invalid section table header")
    file_spans = [(0, _EH.size, "ELF header"),
                  (shoff, _end(shoff, shnum * _SH.size, len(elf), "section table"), "section table")]
    if phnum:
        expected_count = phnum <= 32 if actual else phnum == len(regions)
        _need(expected_count and phentsize == _PH.size and phoff >= _EH.size and phoff % 4 == 0,
              "invalid program table header")
        file_spans.append((phoff, _end(phoff, phnum * _PH.size, len(elf), "program table"), "program table"))
    else:
        _need(phoff == 0 and phentsize in (0, _PH.size), "inconsistent absent program table")

    _need(elf[shoff:shoff + _SH.size] == bytes(_SH.size), "section zero is not null")
    headers = tuple(_Shdr(*_SH.unpack_from(elf, shoff + i * _SH.size)) for i in range(shnum))
    names = _string_table(elf, headers[shstrndx], "section names")
    indices: dict[str, int] = {}
    by_name: dict[str, LinkedSection] = {}
    for i, sh in enumerate(headers[1:], 1):
        name = _string(names, sh.name, "section names")
        _need(bool(name) and name not in indices, f"empty or duplicate section name {name!r}")
        indices[name] = i
        _need(sh.align in (0, 1) or (sh.align & (sh.align - 1) == 0 and
              sh.addr % sh.align == sh.offset % sh.align == 0), f"{name}: bad section alignment")
        if sh.flags & _ALLOC:
            region = regions.get(name)
            _need(region is not None, f"unexpected allocated section {name}")
            _need((sh.kind, sh.flags, sh.link, sh.info, sh.entsize) == (1, _RX, 0, 0, 0),
                  f"{name}: expected executable, read-only, file-backed PROGBITS")
            _need(sh.addr == region.vma and _pc(sh.addr), f"{name}: wrong linked VMA")
            _need(sh.size % 2 == 0 and 0 < sh.size <= region.max_size and
                  (not region.fixed or sh.size == region.max_size), f"{name}: wrong section width/extent")
        else:
            _need(name not in regions, f"{name}: not allocated")
            _metadata(name, sh)
        end = _end(sh.offset, sh.size, len(elf), name)
        file_spans.append((sh.offset, end, name))
        if sh.flags & _ALLOC:
            by_name[name] = LinkedSection(name, sh.offset, sh.addr, elf[sh.offset:end])

    _need(indices.get(".shstrtab") == shstrndx, "invalid .shstrtab index")
    _need(by_name.keys() == regions.keys(), "missing required allocated section(s)")
    _no_overlap(file_spans, "ELF file ranges")
    sections = sorted(by_name.values(), key=lambda sec: sec.vma)
    _no_overlap([(s.vma, s.vma + s.size, s.name) for s in sections], "linked VMA ranges")
    if actual:
        for name in (".pool_routes", ".pool_text"):
            sec = by_name[name]
            _need(WINDOW_START <= sec.vma < sec.vma + sec.size <= WINDOW_END,
                  f"{name}: lies outside the service window")
        _symbols(elf, headers, indices, _ACTUAL_FUNCTIONS)
        metadata = {name: headers[i] for name, i in indices.items() if name not in by_name}
        _pool_segments(elf, phoff, phnum, sections, metadata, shoff, shnum * _SH.size)
        routes = _actual_edges(by_name)
        return ActualLinkedImage(len(elf), _digest(elf), entry, tuple(sections), False, _ACTUAL_FUNCTIONS, routes)
    _symbols(elf, headers, indices, tuple(FunctionExtent(regions[s.name].symbol, s.name, s.vma, s.size)
                                         for s in sections))
    _segments(elf, phoff, phnum, sections)
    _adapter_edges(by_name)
    return LinkedImage(len(elf), _digest(elf), entry, tuple(sections), False)


def inspect_elf(elf: bytes, *, loop_sha256: Mapping[str, str] | None = None) -> LinkedImage:
    """Inspect the original .w26.* proposal; opaque bodies can be pinned separately."""
    image = _parse_elf(elf, actual=False)
    if loop_sha256 is not None:
        _need(isinstance(loop_sha256, Mapping) and len(loop_sha256) == len(LOOP_SECTIONS)
              and all(name in loop_sha256 for name in LOOP_SECTIONS), "pin exactly the two W26 loop sections")
        by_name = {s.name: s for s in image.sections}
        for name in LOOP_SECTIONS:
            expected = loop_sha256[name]
            _pin(expected, name)
            _need(_digest(by_name[name].payload) == expected, f"{name}: loop digest mismatch")
        return replace(image, loop_bodies_pinned=True)
    return image


def inspect_actual_elf(elf: bytes) -> ActualLinkedImage:
    """Inspect the recorded layout, edges and symbols, not the artifact pins.

    Use validate_actual for pinned file identities, original words and exact
    raw overlay checks. A structural pass alone does not identify the C bytes.
    """
    image = _parse_elf(elf, actual=True)
    assert isinstance(image, ActualLinkedImage)  # internal profile invariant
    return image


def _code_offset(pc: int, size: int, base: int, length: int, label: str) -> int:
    offset = pc - base
    _end(offset, size, length, f"{label} @ {pc:#010x} in CODE")
    return offset


def _native(parent: bytes, child: bytes, base: int) -> None:
    def parent_at(pc: int, size: int, label: str) -> bytes:
        off = _code_offset(pc, size, base, len(parent), label)
        return parent[off:off + size]

    def unchanged(pc: int, original: bytes, label: str) -> None:
        off = _code_offset(pc, len(original), base, len(child), label)
        _need(child[off:off + len(original)] == original, f"changed native {label} at {pc:#010x}")

    for hook in _HOOKS:
        _need(parent_at(hook.site, 4, hook.tag) == hook.old_sh,
              f"wrong old SH at {hook.site:#010x} ({hook.tag})")
    for label, pc, expected in _NATIVE_BYTES:
        _need(parent_at(pc, len(expected), label) == expected, f"wrong parent {label} at {pc:#010x}")
        unchanged(pc, expected, label)
    for label, pc, target, rd, width in _NATIVE_EDGES:
        original = parent_at(pc, width, label)
        _edge(original, pc, rd, target, label, width)
        unchanged(pc, original, label)
    # s2 says `ret` without a following PC. Guard either encoding of that
    # alias and preserve whatever encoding is present in the pinned parent.
    ret_pc = 0x84004F48
    original = parent_at(ret_pc, 4, "boot return")
    ret = original[:2] if original.startswith(b"\x82\x80") else original
    _need(ret in (b"\x82\x80", b"\x67\x80\x00\x00"), "wrong parent boot return")
    unchanged(ret_pc, ret, "boot return")


def _unchanged_gap(parent: bytes, child: bytes, start: int, end: int, base: int) -> None:
    # Bound temporary copies even when comparing a long unchanged prefix/suffix.
    for offset in range(start, end, 256 * 1024):
        top = min(end, offset + 256 * 1024)
        if parent[offset:top] != child[offset:top]:
            bad = next(i for i in range(offset, top) if parent[i] != child[i])
            raise ContractError(f"unauthorized CODE delta at VMA {base + bad:#010x} (offset {bad:#x})")


def _runs(before: bytes, after: bytes, offset: int, vma: int) -> tuple[ChangedRun, ...]:
    runs = []
    start = None
    for i, (old, new) in enumerate(zip(before, after, strict=True)):
        if old != new:
            if start is None:
                start = i
        elif start is not None:
            runs.append(ChangedRun(offset + start, vma + start, i - start))
            start = None
    if start is not None:
        runs.append(ChangedRun(offset + start, vma + start, len(after) - start))
    return tuple(runs)


def _check_pair(parent_code: bytes, child_code: bytes, code_base: int,
                expected_parent_sha256: str) -> str:
    _blob(parent_code, MAX_CODE_BYTES, "parent CODE")
    _blob(child_code, MAX_CODE_BYTES, "child CODE")
    length = len(parent_code)
    _need(len(child_code) == length, "CODE lengths differ")
    _need(_pc(code_base) and code_base + length <= _U32_END, "invalid CODE base or extent")
    _code_offset(0x8400420A, WINDOW_END - 0x8400420A, code_base, length, "W26 CODE envelope")
    _pin(expected_parent_sha256, "parent CODE")
    parent_sha = _digest(parent_code)
    _need(parent_sha == expected_parent_sha256, "parent CODE digest mismatch")
    return parent_sha


def _compare_overlay(image: LinkedImage, parent_code: bytes, child_code: bytes,
                     code_base: int, parent_sha: str) -> ValidationReport:
    length = len(parent_code)
    width = WINDOW_END - WINDOW_START
    window = _code_offset(WINDOW_START, width, code_base, length, "W26 window")
    _need(parent_code[window:window + width] == bytes(width), "parent W26 window is not all zero")
    _native(parent_code, child_code, code_base)

    last = 0
    deltas = []
    for sec in image.sections:
        off = _code_offset(sec.vma, sec.size, code_base, length, sec.name)
        _need(last <= off, f"{sec.name}: overlapping CODE overlay")
        _unchanged_gap(parent_code, child_code, last, off, code_base)
        last = off + sec.size
        _need(child_code[off:last] == sec.payload, f"{sec.name}: child CODE differs from ELF payload")
        runs = _runs(parent_code[off:last], sec.payload, off, sec.vma)
        deltas.append(SectionDelta(sec.name, sec.file_offset, sec.vma, off, sec.size,
                                   sum(run.size for run in runs), runs))
    _unchanged_gap(parent_code, child_code, last, length, code_base)
    return ValidationReport(image.file_bytes, image.sha256, image.entry, code_base, length,
                            parent_sha, _digest(child_code), sum(d.section_bytes for d in deltas),
                            sum(d.changed_bytes for d in deltas), image.loop_bodies_pinned, tuple(deltas))


def validate(elf: bytes, parent_code: bytes, child_code: bytes, *, code_base: int,
             expected_parent_sha256: str = W25_CODE_SHA256,
             loop_sha256: Mapping[str, str] | None = None) -> ValidationReport:
    """Check the original synthetic profile's exact section overlays in flat CODE."""
    parent_sha = _check_pair(parent_code, child_code, code_base, expected_parent_sha256)
    return _compare_overlay(inspect_elf(elf, loop_sha256=loop_sha256), parent_code, child_code,
                            code_base, parent_sha)


def validate_actual(elf: bytes, parent_code: bytes, child_code: bytes, *, code_base: int = ACTUAL_CODE_BASE,
                    pins: ActualPins = ACTUAL_PINS) -> ActualValidationReport:
    """Validate recorded W26 by default; explicit alternate pins are for offline controls.

    `code_base` is the VMA represented by flat CODE byte 0, not an ELF offset
    or an endpoint address. All buffers are immutable bytes, never loaded.
    """
    _need(isinstance(pins, ActualPins), "expected ActualPins")
    section_pins = pins.section_sha256
    _need(isinstance(section_pins, Mapping) and section_pins.keys() == _ACTUAL_REGIONS.keys(),
          "pin exactly the six actual allocated sections")
    _pin(pins.elf_sha256, "ELF")
    _pin(pins.child_code_sha256, "child CODE")
    parent_sha = _check_pair(parent_code, child_code, code_base, pins.parent_code_sha256)
    image = inspect_actual_elf(elf)
    _need(image.sha256 == pins.elf_sha256, "actual ELF digest mismatch")
    for sec in image.sections:
        pin = section_pins[sec.name]
        _pin(pin, sec.name)
        _need(_digest(sec.payload) == pin, f"{sec.name}: section digest mismatch")
    delta = _compare_overlay(replace(image, loop_bodies_pinned=True), parent_code, child_code,
                             code_base, parent_sha)
    _need(delta.child_code_sha256 == pins.child_code_sha256, "actual child CODE digest mismatch")
    return ActualValidationReport(delta, image.functions, image.routes)


def _read_regular(path: str | Path, cap: int) -> bytes:
    path = Path(path)
    prior = path.stat()
    _need(stat.S_ISREG(prior.st_mode) and 0 < prior.st_size <= cap, f"{path}: not a bounded regular file")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        current = os.fstat(stream.fileno())
        _need(stat.S_ISREG(current.st_mode) and 0 < current.st_size <= cap and
              (current.st_dev, current.st_ino) == (prior.st_dev, prior.st_ino), f"{path}: file changed at open")
        data = stream.read(current.st_size + 1)
        after = os.fstat(stream.fileno())
    _need(len(data) == current.st_size == after.st_size and
          (current.st_mtime_ns, current.st_ctime_ns) == (after.st_mtime_ns, after.st_ctime_ns),
          f"{path}: file changed while reading")
    return data


def validate_files(elf_path: str | Path, parent_path: str | Path, child_path: str | Path, *, code_base: int,
                   expected_parent_sha256: str = W25_CODE_SHA256,
                   loop_sha256: Mapping[str, str] | None = None) -> ValidationReport:
    """Bounded reads of caller-selected, stable offline regular files; no writes."""
    return validate(_read_regular(elf_path, MAX_ELF_BYTES), _read_regular(parent_path, MAX_CODE_BYTES),
                    _read_regular(child_path, MAX_CODE_BYTES), code_base=code_base,
                    expected_parent_sha256=expected_parent_sha256, loop_sha256=loop_sha256)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", default=os.environ.get("W26_ELF"))
    parser.add_argument("--parent-code", default=os.environ.get("W26_PARENT_CODE"))
    parser.add_argument("--child-code", default=os.environ.get("W26_CHILD_CODE"))
    parser.add_argument("--code-base", type=lambda value: int(value, 0), required=True)
    parser.add_argument("--parent-sha256", default=W25_CODE_SHA256, help="override only for a separate trusted fixture")
    parser.add_argument("--index-sha256")
    parser.add_argument("--zero-sha256")
    args = parser.parse_args(argv)
    if not (args.elf and args.parent_code and args.child_code):
        parser.error("supply ELF, parent CODE and child CODE paths (options or W26_* environment variables)")
    if (args.index_sha256 is None) != (args.zero_sha256 is None):
        parser.error("supply both loop hashes or neither")
    pins = None if args.index_sha256 is None else dict(zip(LOOP_SECTIONS, (args.index_sha256, args.zero_sha256)))
    try:
        report = validate_files(args.elf, args.parent_code, args.child_code, code_base=args.code_base,
                                expected_parent_sha256=args.parent_sha256, loop_sha256=pins)
    except (ContractError, OSError) as error:
        parser.exit(2, f"W26 contract rejected: {error}\n")
    print(json.dumps(asdict(report), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
