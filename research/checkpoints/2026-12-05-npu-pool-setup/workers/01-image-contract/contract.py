"""Read-only W28 ELF section-overlay contract for RV32 raw CODE."""

import argparse
from collections import namedtuple
import hashlib
import json
import os
from pathlib import Path
import stat
from struct import Struct
import sys


BASE = 0x84000000
SPANS = ((0x84004CCC, 0x84004D0E), (0x84004E76, 0x84004F4A))
ISLAND = (0x8405B000, 0x8405B800)
SITES = (
    (0x84004CCC, b"w28_stand_route",       0x84004D0C),
    (0x84004E78, b"w28_boot_route",        0x84004EC6),
    (0x84004ECA, b"w28_small_ptr_route",   0x84004ECE),
    (0x84004EE4, b"w28_small_clear_route", 0x84004EEC),
    (0x84004EEE, b"w28_regular_ptr_route", 0x84004EF2),
    (0x84004F34, b"w28_finish_route",      0x84004F44),
)
FILLS = ((0x84004ED2, 0x84059000), (0x84004EF6, 0x840590A0),
         (0x84004F1E, 0x84059140))
GETTER_LINKS = (0x84004ECA, 0x84004EEE, 0x84004F2C)
W27_SHA256 = "6114c8d663a9a7269f5bbbb4b0b4ab2b8bba568954669105448c647bf3041f71"
MAX_BYTES = 64 << 20

_EH = Struct("<16sHHIIIIIHHHHHH")
_SH = Struct("<10I")
_PH = Struct("<8I")
_SYM = Struct("<IIIBBH")
_Section = namedtuple("_Section", "name kind flags va offset size link info align entsize")
_AX = 0x6  # SHF_ALLOC | SHF_EXECINSTR


class ContractError(ValueError):
    """The supplied triple does not meet the static contract."""


def _need(condition, message):
    if not condition:
        raise ContractError(message)


def _strings(elf, sections, index):
    _need(0 < index < len(sections) and sections[index].kind == 3, "invalid string table index")
    s = sections[index]
    data = elf[s.offset:s.offset + s.size]
    _need(data[:1] == data[-1:] == b"\0", "invalid ELF string table")
    return data


def _sections(elf, code_end):
    _need(len(elf) >= _EH.size, "truncated ELF header")
    ident, kind, machine, ver, _, phoff, shoff, _, ehsize, phe, phn, she, shn, shstr = _EH.unpack_from(elf)
    _need(ident[:7] == b"\x7fELF\x01\x01\x01" and (kind, machine, ver) == (2, 243, 1),
          "expected little-endian RV32 ELF32 ET_EXEC")
    _need(ehsize == _EH.size and she == _SH.size and 0 < shn < 0xFF00 and shstr < shn,
          "invalid or extended ELF section numbering")
    shend = shoff + she * shn
    _need(shoff >= ehsize and shoff % 4 == 0 and shend <= len(elf), "section table out of bounds")
    file_ranges = [(0, ehsize), (shoff, shend)]
    if phn:
        phend = phoff + phe * phn
        _need(phn != 0xFFFF and phe == _PH.size and phoff >= ehsize and
              phoff % 4 == 0 and phend <= len(elf), "program table out of bounds")
        file_ranges.append((phoff, phend))
        for ptype, off, va, _, filesz, memsz, _, _ in _PH.iter_unpack(memoryview(elf)[phoff:phend]):
            if ptype:
                _need(off + filesz <= len(elf), "program header file range out of bounds")
            if ptype == 1:  # PT_LOAD, sanity only; segments never supply overlay bytes.
                _need(filesz <= memsz and va + memsz <= 1 << 32, "invalid PT_LOAD extent")
    else:
        _need(phoff == 0, "program table offset without entries")

    sections = [_Section(*row) for row in _SH.iter_unpack(memoryview(elf)[shoff:shend])]
    _need(not any(sections[0]), "invalid first section header")
    ranges = SPANS + (ISLAND,)
    groups = [[], [], []]
    for i, s in enumerate(sections[1:], 1):
        if s.kind == 0:  # SHT_NULL
            _need(not any(s), f"invalid null section {i}")
            continue
        _need(not s.align or not (s.align & (s.align - 1)), f"invalid alignment in section {i}")
        if s.kind != 8:  # SHT_NOBITS has no file extent.
            _need(s.offset + s.size <= len(elf), f"section {i} out of file bounds")
            if s.size:
                file_ranges.append((s.offset, s.offset + s.size))
        if not (s.flags & _AX):
            continue  # Non-allocated, non-executable metadata never enters CODE.
        _need(s.kind == 1 and s.flags == _AX and s.size > 0 and not ((s.va | s.size) & 1)
              and (not s.align or s.va % s.align == 0), f"section {i} is not nonempty aligned AX PROGBITS")
        end = s.va + s.size
        _need(end <= code_end, f"section {i} extends beyond raw CODE")
        for group, (lo, hi) in zip(groups, ranges):
            if lo <= s.va and end <= hi:
                group.append((s.va, end, i))
                break
        else:
            raise ContractError(f"allocated section {i} outside allowed ranges at {s.va:#x}")

    file_ranges.sort()
    _need(all(b <= c for (_, b), (c, _) in zip(file_ranges, file_ranges[1:])), "overlapping ELF file extents")
    if shstr:
        names = _strings(elf, sections, shstr)
        _need(all(s.name < len(names) for s in sections), "invalid section name index")
    for index, (group, (lo, hi)) in enumerate(zip(groups, ranges)):
        group.sort()
        cursor = lo
        for start, end, _ in group:
            _need(start >= cursor, "overlapping executable sections")
            _need(index == 2 or start == cursor, "hole in stationary ELF coverage")
            cursor = end
        _need(bool(group) if index == 2 else cursor == hi, "missing island or incomplete stationary coverage")
    return sections, groups


def _word(raw, pc, size):
    i = pc - BASE
    return int.from_bytes(raw[i:i + size], "little")


def _layout(raw, pc, end):
    """Locate 16/32-bit instruction starts without claiming ISA semantics."""
    starts = {}
    while pc < end:
        half = _word(raw, pc, 2)
        width = 2 if half & 3 != 3 else 4
        _need(half & 0x1F != 0x1F and pc + width <= end,
              f"unsupported or truncated instruction at {pc:#x}")
        starts[pc] = width
        pc += width
    return starts


def _sx(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def _jal(raw, pc):
    w = _word(raw, pc, 4)
    _need(w & 0x7F == 0x6F, f"not a JAL at {pc:#x}")
    imm = (((w >> 31) & 1) << 20 | ((w >> 21) & 0x3FF) << 1 |
           ((w >> 20) & 1) << 11 | (w & 0xFF000))
    return (w >> 7) & 31, pc + _sx(imm, 21)


def _cjal_target(w, pc):
    _need(w & 0xE003 == 0x2001, f"getter is not RV32 C.JAL at {pc:#x}")
    imm = (((w >> 12) & 1) << 11 | ((w >> 11) & 1) << 4 | ((w >> 9) & 3) << 8 |
           ((w >> 8) & 1) << 10 | ((w >> 7) & 1) << 6 | ((w >> 6) & 1) << 7 |
           ((w >> 3) & 7) << 1 | ((w >> 2) & 1) << 5)
    return pc + _sx(imm, 12)


def _routes(elf, sections, island, child):
    tables = [s for s in sections if s.kind == 2]  # SHT_SYMTAB
    _need(len(tables) == 1, "one static symbol table is required")
    sym = tables[0]
    _need(sym.entsize == _SYM.size and sym.size >= _SYM.size and sym.size % _SYM.size == 0,
          "invalid ELF32 symbol table extent")
    strings = _strings(elf, sections, sym.link)
    starts = {i: _layout(child, lo, hi) for lo, hi, i in island}
    wanted = {name for _, name, _ in SITES}
    limit = max(map(len, wanted)) + 1
    found = {}
    for off, va, size, info, _, owner in _SYM.iter_unpack(memoryview(elf)[sym.offset:sym.offset + sym.size]):
        _need(off < len(strings), "invalid symbol name index")
        name = strings[off:off + limit].partition(b"\0")[0]
        if name not in wanted:
            continue
        _need(name not in found and owner in starts and (info & 15) in (0, 2),
              f"duplicate or non-island route symbol {name.decode()}")
        s = sections[owner]
        _need(va in starts[owner] and va + size <= s.va + s.size,
              f"not an island instruction boundary or invalid extent for {name.decode()}")
        found[name] = va
    _need(found.keys() == wanted and len(set(found.values())) == len(wanted),
          "missing or aliased route entries")
    return found


def _differences(parent, child, islands):
    last = BASE
    p, c = memoryview(parent), memoryview(child)
    code_end = BASE + len(parent)
    # W28 site words and ELF-backed island bytes are the only exceptions.
    # The sentinel checks everything after the final mapped section, too.
    allowed = [(pc, pc + 4) for pc, _, _ in SITES] + islands + [(code_end, code_end)]
    stationary = island = 0
    for lo, hi in sorted(allowed):
        before, after = p[last - BASE:lo - BASE], c[last - BASE:lo - BASE]
        if before != after:
            first = next(i for i, (a, b) in enumerate(zip(before, after)) if a != b)
            raise ContractError(f"unexpected CODE byte change at {last + first:#x}")
        changed = sum(a != b for a, b in zip(p[lo - BASE:hi - BASE], c[lo - BASE:hi - BASE]))
        if lo < ISLAND[0]:
            stationary += changed
        else:
            island += changed
        last = hi
    return stationary, island


def validate(elf, parent, child):
    """Validate three bytes objects relative to the supplied parent; return a JSON-ready report."""
    _need(all(isinstance(x, bytes) and len(x) <= MAX_BYTES for x in (elf, parent, child)),
          "expected bytes inputs of at most 64 MiB each")
    code_end = BASE + len(parent)
    _need(len(parent) == len(child) and code_end >= SPANS[-1][1], "invalid raw CODE lengths")
    sections, groups = _sections(elf, code_end)
    payload_bytes = 0
    for group in groups:
        for lo, hi, i in group:
            s = sections[i]
            _need(child[lo - BASE:hi - BASE] == elf[s.offset:s.offset + s.size],
                  f"ELF payload does not match child at {lo:#x}")
            payload_bytes += s.size

    routes = _routes(elf, sections, groups[2], child)
    old, new = ({pc: w for lo, hi in SPANS for pc, w in _layout(raw, lo, hi).items()}
                for raw in (parent, child))
    entries = []
    for pc, name, rejoin in SITES:
        _need(old.get(pc) == 4 and new.get(pc) == 4 and pc + 4 in old and
              rejoin in old and rejoin in new,
              f"site or rejoin crosses instruction boundary at {pc:#x}")
        _need(_word(parent, pc, 4) != _word(child, pc, 4), f"site not replaced at {pc:#x}")
        target = routes[name]
        _need(_jal(child, pc) == (0, target), f"expected JAL x0 to {name.decode()} at {pc:#x}")
        entries.append({"site": pc, "symbol": name.decode(), "target": target, "native_rejoin": rejoin})
    for pc, target in FILLS:
        _need(old.get(pc) == new.get(pc) == 4 and _jal(parent, pc)[1] == target and
              _word(parent, pc, 4) == _word(child, pc, 4), f"changed or invalid W26 fill at {pc:#x}")
    getters = []
    for link in GETTER_LINKS:
        pc = link - 2
        w = _word(parent, pc, 2)
        _need(old.get(pc) == new.get(pc) == 2 and link in old and link in new and
              w == _word(child, pc, 2), f"changed or invalid getter link at {pc:#x}")
        target = _cjal_target(w, pc)
        _need(BASE <= target <= code_end - 2, f"getter target outside raw CODE at {pc:#x}")
        getters.append({"site": pc, "target": target, "return_pc": link})

    stationary, island = _differences(parent, child, [(lo, hi) for lo, hi, _ in groups[2]])
    return {"elf_file_bytes": len(elf), "elf_payload_bytes": payload_bytes,
            "code_bytes": len(child), "different_code_bytes": stationary + island,
            "different_stationary_bytes": stationary, "different_island_bytes": island,
            "sites": entries, "getter_links": getters}


def _read_local(filename):
    path = Path(filename)
    meta = path.stat()
    _need(stat.S_ISREG(meta.st_mode) and meta.st_size <= MAX_BYTES, f"not a bounded regular file: {path}")
    with path.open("rb") as f:
        data = f.read(MAX_BYTES + 1)
    _need(len(data) <= MAX_BYTES, f"file exceeds byte limit: {path}")
    return data


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check local W28 ELF/parent/child without loading them")
    parser.add_argument("files", nargs="*", metavar="FILE", help="ELF PARENT_CODE CHILD_CODE (or use W28_* env)")
    files = parser.parse_args(argv).files or [os.environ.get(k) for k in
                                             ("W28_ELF", "W28_PARENT_CODE", "W28_CHILD_CODE")]
    if len(files) != 3 or not all(files):
        parser.error("supply ELF PARENT_CODE CHILD_CODE or all three W28 input variables")
    try:
        elf_path, parent_path, child_path = files
        parent = _read_local(parent_path)
        _need(hashlib.sha256(parent).hexdigest() == W27_SHA256, "parent SHA-256 is not the recorded W27 CODE")
        report = validate(_read_local(elf_path), parent, _read_local(child_path))
    except (OSError, ContractError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
