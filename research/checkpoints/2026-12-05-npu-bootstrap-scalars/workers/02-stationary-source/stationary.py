"""Read-only original-form check for the two W30 stationary functions (s1-s3).

Compare a freshly linked, unstripped reference ELF with the original bytes in
flat W29 parent CODE, not W30 child CODE. Both full extents count, including
instructions outside the normal zero-valued invocation. Nothing is executed
or loaded, and no adapter or receipt schema is assumed. The result maps section
names to locally computed SHA-256 digests; it does not contain firmware bytes.

Example local build and check (use the installed RISC-V toolchain prefix):
  riscv32-unknown-elf-gcc -c -march=rv32imac -mabi=ilp32 -mno-relax reference.S -o reference.o
  riscv32-unknown-elf-ld -m elf32lriscv --no-relax -T reference.ld -o reference.elf reference.o
  W30_STOCK_ELF=reference.elf python -m unittest -v test_stationary

The last command uses the assigned local W30_PARENT_CODE. With the same local
inputs, `python stationary.py` prints the comparison result as JSON.
"""

import hashlib
import json
import os
from pathlib import Path
import struct
from typing import NamedTuple


_ROM_BASE = 0x84000000
_EXTENTS = (
    (b".sc_force", b"w30_force", 0x8400DACE, 100),
    (b".sc_band0", b"w30_band0", 0x8400DCC0, 26),
)
_EHDR = struct.Struct("<16sHHIIIIIHHHHHH")
_PHDR = struct.Struct("<8I")
_SHDR = struct.Struct("<10I")
_SYM = struct.Struct("<IIIBBH")


class VerificationError(ValueError):
    """The inputs do not establish the expected original extents."""


class _Section(NamedTuple):
    name: int
    kind: int
    flags: int
    address: int
    offset: int
    size: int
    link: int
    info: int
    align: int
    entsize: int


def _require(condition, message):
    if not condition:
        raise VerificationError(message)


def _slice(blob, offset, size, purpose):
    _require(0 <= offset <= len(blob) and 0 <= size <= len(blob) - offset,
             f"truncated or out-of-range {purpose}")
    return blob[offset:offset + size]


def _name(strings, offset):
    end = strings.find(b"\0", offset)
    _require(0 <= offset < len(strings) and end >= 0, "invalid ELF string offset or terminator")
    return strings[offset:end]


class _Elf:
    """Only the ELF32 tables needed for the linked reference; no extended numbering."""

    def __init__(self, blob):
        self.blob = blob
        (ident, kind, machine, version, _, phoff, shoff, _, ehsize,
         phsize, phnum, shsize, shnum, shstr) = _EHDR.unpack(
             _slice(blob, 0, _EHDR.size, "ELF header"))
        _require(ident[:7] == b"\x7fELF\x01\x01\x01", "expected little-endian ELF32 version 1")
        _require((kind, machine, version, ehsize) == (2, 243, 1, _EHDR.size),
                 "expected linked ELF32 RISC-V ET_EXEC")
        _require(shoff >= ehsize and shsize == _SHDR.size and 0 < shstr < shnum < 0xFF00,
                 "unsupported ELF section table layout")
        headers = _slice(blob, shoff, shsize * shnum, "ELF section table")
        self.sections = [_Section(*fields) for fields in _SHDR.iter_unpack(headers)]
        strings = self._strings(shstr)
        self.names = [_name(strings, sec.name) for sec in self.sections]

        _require(phoff >= ehsize and phsize == _PHDR.size and 0 < phnum < 0xFFFF,
                 "unsupported ELF program header layout")
        headers = _slice(blob, phoff, phsize * phnum, "ELF program header table")
        self.loads = [p for p in _PHDR.iter_unpack(headers) if p[0] == 1]  # PT_LOAD

        symtabs = [sec for sec in self.sections if sec.kind == 2]  # SHT_SYMTAB
        _require(len(symtabs) == 1, "expected one ELF symbol table; link unstripped")
        table = symtabs[0]
        _require(table.entsize == _SYM.size and table.size >= _SYM.size
                 and table.size % _SYM.size == 0, "invalid ELF32 symbol table size")
        strings = self._strings(table.link)
        self.symbols = {symbol: [] for _, symbol, _, _ in _EXTENTS}
        for offset, value, size, info, _, index in _SYM.iter_unpack(self._data(table)):
            name = _name(strings, offset)
            if name in self.symbols:
                self.symbols[name].append((value, size, info, index))

    def _data(self, section):
        return _slice(self.blob, section.offset, section.size, "ELF section data")

    def _strings(self, index):
        _require(0 < index < len(self.sections) and self.sections[index].kind == 3,
                 "invalid ELF string table index or type")
        return self._data(self.sections[index])

    def executable_bytes(self, name, pc, size, *, symbol=None):
        """Extract an exact file-backed section, optionally checking its native symbol."""
        display = name.decode("ascii")
        matches = [i for i, sec_name in enumerate(self.names) if sec_name == name]
        _require(len(matches) == 1, f"{display}: expected exactly one section")
        index = matches[0]
        sec = self.sections[index]
        _require(sec.kind == 1 and sec.flags == 6,
                 f"{display}: expected allocated executable PROGBITS")
        _require((sec.address, sec.size) == (pc, size), f"{display}: wrong native address or extent")
        if symbol is not None:
            _require(self.symbols[symbol] == [(pc, size, 0x12, index)],  # GLOBAL FUNC
                     f"{display}: wrong function symbol or extent")
        data = self._data(sec)

        # Verify the section's file offsets agree with its linked virtual mapping.
        loads = [p for p in self.loads if p[5] and p[2] < pc + size and pc < p[2] + p[5]]
        _require(len(loads) == 1, f"{display}: missing or ambiguous PT_LOAD coverage")
        _, offset, vaddr, _, filesz, memsz, flags, _ = loads[0]
        delta = pc - vaddr
        _require(0 <= delta and delta + size <= filesz <= memsz
                 and offset + filesz <= len(self.blob) and offset + delta == sec.offset
                 and (flags & 5) == 5, f"{display}: inconsistent file-backed executable PT_LOAD")
        return data

    def native_bytes(self, name, symbol, pc, size):
        return self.executable_bytes(name, pc, size, symbol=symbol)


def verify(elf_bytes, rom):
    """Compare the linked ELF bytes to a seekable, read-only flat CODE stream."""
    elf = _Elf(elf_bytes)
    digests = {}
    for name, symbol, pc, size in _EXTENTS:
        display = name.decode("ascii")
        linked = elf.native_bytes(name, symbol, pc, size)
        rom.seek(pc - _ROM_BASE)
        original = rom.read(size)
        _require(len(original) == size, f"{display}: ROM ends before the native extent")
        if linked != original:
            first = next(i for i in range(size) if linked[i] != original[i])
            raise VerificationError(f"{display}: ROM byte mismatch at 0x{pc + first:08x}")
        digests[display] = hashlib.sha256(original).hexdigest()
    return digests


def _input_path(path, variable):
    if path is None:
        path = os.environ.get(variable)
        _require(path, f"{variable} must name the assigned local input file")
    return Path(path)


def check(elf_path=None, rom_path=None):
    """Check local paths; defaults are W30_STOCK_ELF and W30_PARENT_CODE."""
    elf = _input_path(elf_path, "W30_STOCK_ELF")
    parent = _input_path(rom_path, "W30_PARENT_CODE")
    with parent.open("rb") as rom:
        return verify(elf.read_bytes(), rom)


if __name__ == "__main__":
    try:
        print(json.dumps(check(), sort_keys=True))
    except (OSError, VerificationError) as exc:
        raise SystemExit(f"stationary: {exc}") from None
