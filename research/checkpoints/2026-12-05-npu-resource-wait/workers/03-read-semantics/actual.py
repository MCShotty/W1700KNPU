"""Offline role 03 qualification using the mounted W31 artifacts.

The hosted experiment checks values and snapshots of private RAM. The
instruction proof is separate: it is about the pinned RV32 ELF leaf, not
about the hosted shared libraries' instruction streams or a device run.
"""

from collections import namedtuple
import ctypes
import hashlib
import json
import os
from pathlib import Path
import struct


READER = "w31_read_resident"
CELL = "w31_resident_declaration"
_ELF_SHA = "6f13e14ed72ec52b69c4064e1b70bd91894c70004d5f881b8e6c39a60eee1d7e"
_PAIR_SHA = "9937b7f1b8f95bd9442a02f56d0ad4a6b842932286becdd5f0e9602cf8c602cf"
_LAYOUT = {
    ".rw_first": ("w31_first", 0x84004F0A, 4),
    ".rw_retry": ("w31_retry", 0x84004F16, 4),
    ".rw_route": ("w31_wait_route", 0x8405D000, 44),
    ".rw_text": (READER, 0x8405D02C, 10),
}


def _need(condition, message):
    if not condition:
        raise AssertionError(message)


def _path(variable, *, directory=False):
    value = os.environ.get(variable)
    _need(bool(value), f"missing required input {variable}")
    path = Path(value).resolve(strict=True)
    _need(path.is_dir() if directory else path.is_file(), f"invalid {variable} input type")
    return path


def _sha(data):
    return hashlib.sha256(data).hexdigest()


_Section = namedtuple("_Section", "name kind flags addr off size link info align entsize")
_Symbol = namedtuple("_Symbol", "info section addr size")


class _Elf:
    """Read named sections and symbols from ordinary little-endian ELF32/64."""

    def __init__(self, raw, label):
        self.raw = raw
        self.label = label
        _need(raw[:4] == b"\x7fELF" and raw[4:7] in (b"\x01\x01\x01", b"\x02\x01\x01"),
              f"{label}: not little-endian ELF32/64")
        self.bits = 32 if raw[4] == 1 else 64
        wide = self.bits == 64
        eh = struct.Struct("<HHIQQQIHHHHHH" if wide else "<HHIIIIIHHHHHH")
        sh = struct.Struct("<IIQQQQIIQQ" if wide else "<IIIIIIIIII")
        self.sym = struct.Struct("<IBBHQQ" if wide else "<IIIBBH")
        hdr = eh.unpack(self._slice(16, eh.size))
        self.kind, self.machine = hdr[:2]
        shoff, ehsize = hdr[5], hdr[7]
        entsize, count, strindex = hdr[10:13]
        _need(hdr[2] == 1 and ehsize == 16 + eh.size and shoff >= ehsize and
              entsize == sh.size and 0 < strindex < count,
              f"{label}: invalid or unsupported section table")
        self.sections = [_Section(*row) for row in sh.iter_unpack(self._slice(shoff, count * entsize))]
        names = self._strings(strindex)
        self.names = [self._string(names, sec.name) for sec in self.sections]

    def _slice(self, offset, size):
        _need(0 <= offset <= offset + size <= len(self.raw), f"{self.label}: truncated ELF range")
        return self.raw[offset:offset + size]

    def contents(self, sec):
        _need(sec.kind != 8, f"{self.label}: NOBITS section has no file bytes")
        return self._slice(sec.off, sec.size)

    def _strings(self, index):
        _need(0 < index < len(self.sections) and self.sections[index].kind == 3,
              f"{self.label}: invalid ELF string table")
        return self.contents(self.sections[index])

    def _string(self, table, start):
        stop = table.find(b"\0", start)
        _need(0 <= start <= stop < len(table), f"{self.label}: invalid ELF string offset")
        return table[start:stop]

    def section(self, name):
        key = name.encode("ascii")
        indexes = [i for i, n in enumerate(self.names) if n == key]
        _need(len(indexes) == 1, f"{self.label}: expected one {name} section")
        index, = indexes
        return index, self.sections[index]

    def symbols(self, names, *, dynamic=False):
        _, table = self.section(".dynsym" if dynamic else ".symtab")
        _need(table.kind == (11 if dynamic else 2) and table.entsize == self.sym.size and
              table.size % self.sym.size == 0, f"{self.label}: invalid ELF symbol table")
        strings = self._strings(table.link)
        wanted = {name.encode("ascii"): name for name in names}
        result = {}
        for row in self.sym.iter_unpack(self.contents(table)):
            if self.bits == 32:
                offset, addr, size, info, _, section = row
            else:
                offset, info, _, section, addr, size = row
            name = wanted.get(self._string(strings, offset))
            if name is not None:
                _need(name not in result and 0 < section < len(self.sections),
                      f"{self.label}: {name} is duplicate or not section-defined")
                result[name] = _Symbol(info, section, addr, size)
        missing = set(wanted.values()) - result.keys()
        _need(not missing, f"{self.label}: missing required symbols {sorted(missing)}")
        return result


def _decode_leaf(body, pc):
    """Decode the complete three-instruction RV32 leaf, never execute it.

    The ELF and section pins bind the literal to this revision. This decoder
    checks how the address and ABI return are formed, not a physical mapping.
    """
    _need(len(body) == 10, "reader does not consist of two 32-bit instructions and a 16-bit return")
    setup, load, ret = struct.unpack("<IIH", body)
    opcode = setup & 0x7F
    base = (setup >> 7) & 31
    _need(opcode in (0x37, 0x17) and base in (*range(5, 8), *range(10, 18), *range(28, 32)),
          "reader must form a fixed address in a caller-saved register")
    _need((load & 0x7F) == 0x03 and ((load >> 12) & 7) == 2 and
          ((load >> 7) & 31) == 10 and ((load >> 15) & 31) == base,
          "reader must lw a0 directly from that fixed base plus its immediate")
    _need(ret == 0x8082, "reader must end immediately with c.jr ra")
    # U-type upper immediate, plus signed I-type 12-bit displacement (RV32).
    displacement = (load >> 20) - (0x1000 if load >> 31 else 0)
    origin = pc if opcode == 0x17 else 0
    address = (origin + (setup & 0xFFFFF000) + displacement) & 0xFFFFFFFF
    _need(address % 4 == 0, "decoded resident word address is not aligned")
    return ("auipc" if opcode == 0x17 else "lui"), address


def _source_elf(here, candidate):
    pair_bytes = (here / "PAIR.json").read_bytes()
    _need(_sha(pair_bytes) == _PAIR_SHA, "W31 raw PAIR.json digest mismatch")
    build = json.loads(pair_bytes)["build"]
    linked = json.loads((here / "LINKED.json").read_bytes())
    _need(linked["pair"] == _PAIR_SHA, "LINKED does not identify the mounted PAIR.json")

    # W31_ELF is the candidate, not either original-decision reference ELF.
    raw = candidate.read_bytes()
    digest = _sha(raw)
    _need(digest == _ELF_SHA == build["elf"] == linked["elf"], "W31 candidate ELF digest mismatch")
    elf = _Elf(raw, "W31_ELF")
    _need((elf.bits, elf.kind, elf.machine) == (32, 2, 243), "candidate is not an RV32 executable ELF")
    symbols = elf.symbols(name for name, _, _ in _LAYOUT.values())
    leaf_instructions = None
    for section, (name, pc, size) in _LAYOUT.items():
        index, entry = elf.section(section)
        sym = symbols[name]
        _need(entry.kind == 1 and (entry.flags & 6) == 6 and (entry.addr, entry.size) == (pc, size),
              f"wrong geometry or flags for {section}")
        _need((sym.section, sym.addr, sym.size) == (index, pc, size), f"wrong ELF extent for {name}")
        report = linked["symbols"][name]
        _need(build["symbols"][name] == {"pc": pc, "bytes": size} and
              (report["pc"], report["elf_bytes"], report["analyzed_bytes"]) == (pc, size, size),
              f"wrong PAIR/LINKED extent for {name}")
        body = elf.contents(entry)  # The entire section is the entire named symbol.
        _need(build["sections"][section] == {"pc": pc, "bytes": size, "sha256": _sha(body)},
              f"wrong PAIR geometry or original bytes for {section}")
        if name == READER:
            _need((sym.info & 15) == 2, "RV32 reader is not an ELF function")
            setup, _ = _decode_leaf(body, pc)
            leaf_instructions = [setup, "lw", "c.jr ra"]
    return {
        "sha256": digest,
        "leaf_section": ".rw_text",
        "symbol_bytes": {name: sym.size for name, sym in symbols.items()},
        "instructions": leaf_instructions,
        "memory_operations": 1,
        "loads": 1,
        "load_width_bytes": 4,
        "stores": 0,
        "secondary_dereferences": 0,
    }


def _host_symbols(path, label):
    elf = _Elf(path.read_bytes(), label)
    _need(elf.kind == 3, f"{label}: expected a hosted shared ELF (ET_DYN)")
    symbols = elf.symbols((READER, CELL), dynamic=True)
    for name, kind, flags in ((READER, 2, 6), (CELL, 1, 3)):
        sym = symbols[name]
        sec = elf.sections[sym.section]
        _need((sym.info & 15) == kind and (sec.flags & flags) == flags and sym.size > 0 and
              sec.addr <= sym.addr < sym.addr + sym.size <= sec.addr + sec.size,
              f"{label}: invalid exported {name} kind, size, or extent")
    _need(symbols[CELL].size == ctypes.sizeof(ctypes.c_uint32) == 4,
          f"{label}: declaration is not a four-byte ELF object")
    return symbols


_Host = namedtuple("_Host", "library read cell read_addr cell_addr")


def _load(path, symbols, label):
    library = ctypes.CDLL(os.fspath(path), mode=os.RTLD_LOCAL | os.RTLD_NOW)
    read = getattr(library, READER)
    read.argtypes = []
    read.restype = ctypes.c_uint32
    cell = ctypes.c_uint32.in_dll(library, CELL)
    read_addr = ctypes.cast(read, ctypes.c_void_p).value
    cell_addr = ctypes.addressof(cell)
    _need(read_addr is not None and read_addr - symbols[READER].addr == cell_addr - symbols[CELL].addr,
          f"{label}: reader and declaration do not resolve at their ELF offsets in one image")
    return _Host(library, read, cell, read_addr, cell_addr)


def _hosted(proposal, firmware):
    _need(not proposal.samefile(firmware), "proposal and firmware must be separate shared-library files")
    paths = {"proposal": proposal, "firmware": firmware}
    metadata = {role: _host_symbols(path, role) for role, path in paths.items()}
    hosts = tuple(_load(path, metadata[role], role) for role, path in paths.items())
    left, right = hosts
    _need(left.library._handle != right.library._handle and left.read_addr != right.read_addr and
          left.cell_addr != right.cell_addr, "hosted reader functions or cells alias across libraries")

    # Different scalar words in the two cells also expose accidental interposition.
    # Only this harness seeds them; neither the seeds nor the returns are addresses.
    states = ((0, 0xFEDCBA98), (1, 0), (0x80000000, 0x01020304),
              (0, 0xFFFFFFFF), (0xFFFFFFFF, 0), (0x01020304, 1), (0, 0x80000000))
    repeats = 2
    initial = tuple(host.cell.value for host in hosts)
    try:
        for step, words in enumerate(states, start=1):
            for host, word in zip(hosts, words):
                host.cell.value = word
            for repeat in range(1, repeats + 1):
                for i, (role, host) in enumerate(zip(paths, hosts)):
                    where = f"{role}, state {step}, read {repeat}"
                    before = tuple(h.cell.value for h in hosts)
                    _need(before == words, f"{where}: hosted cells do not hold their independent seeds")
                    got = host.read()
                    after = tuple(h.cell.value for h in hosts)
                    _need(got == before[i], f"{where}: uint32 return does not match the current word")
                    _need(after == before, f"{where}: a declaration differs at the return snapshot")
    finally:
        for host, word in zip(hosts, initial):
            host.cell.value = word
    return {
        "distinct_loaded_images": True,
        "symbol_bytes": {role: {name: sym.size for name, sym in syms.items()}
                         for role, syms in metadata.items()},
        "token_transitions_per_library": len(states) - 1,
        "reads_per_state": repeats,
        "calls_per_library": len(states) * repeats,
        "exact_uint32_returns": True,
        "declaration_snapshots_unchanged": True,
        "snapshot_limit": "Before/after equality cannot exclude same-value stores, transient writes, or extra loads.",
    }


def check():
    """Fail closed on missing/mismatching inputs; return a JSON-ready summary."""
    here = _path("W31_HERE", directory=True)
    elf = _path("W31_ELF")
    proposal = _path("W31_PROPOSAL_LIB")
    firmware = _path("W31_FIRMWARE_LIB")
    return {"elf": _source_elf(here, elf), "native": _hosted(proposal, firmware)}


if __name__ == "__main__":
    print(json.dumps(check(), sort_keys=True))
