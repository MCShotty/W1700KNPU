"""Offline role-03 verifier: hosted scalar behavior and linked RV32 leaf bytes.

Inputs are the assigned W30_PROPOSAL_LIB, W30_FIRMWARE_LIB, W30_ELF and
W30_HERE/{PAIR,LINKED}.json. Only the three scalar exports of the hosted
libraries are called. The RV32 ELF is read as data, never loaded or run.
"""

from collections import namedtuple
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import struct


class VerificationError(RuntimeError):
    pass


_SYMBOL_SECTION = {
    "w30_band0": ".sc_band0",
    "w30_force": ".sc_force",
    **{f"w30_{site}_route": ".sc_routes"
       for site in ("band", "store", "first", "second", "third")},
    **{f"w30_{leaf}": ".sc_text"
       for leaf in ("band_line", "flag_store", "flag_read")},
}
_SHORT_ANALYSIS = {"w30_band0": 6, "w30_force": 10}
_ELF_HEADER = struct.Struct("<16sHHIIIIIHHHHHH")
_SECTION_HEADER = struct.Struct("<10I")
_SYMBOL = struct.Struct("<IIIBBH")
_Section = namedtuple("_Section", "name kind flags pc offset size link info align entsize")
_SHA256 = re.compile(r"[0-9a-f]{64}")


def _require(ok, message):
    if not ok:
        raise VerificationError(message)


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _setting(variable):
    value = os.environ.get(variable)
    _require(bool(value), f"{variable} must name an assigned local artifact")
    return Path(value)


def _read(path, label):
    _require(path.is_file(), f"{label}: missing regular file")
    try:
        return path.read_bytes()
    except OSError:
        raise VerificationError(f"{label}: cannot read file") from None


def _inputs():
    here = _setting("W30_HERE")
    return (_read(here / "PAIR.json", "PAIR.json"),
            _read(here / "LINKED.json", "LINKED.json"),
            _read(_setting("W30_ELF"), "W30_ELF"))


def _unique_object(pairs):
    result = dict(pairs)
    _require(len(result) == len(pairs), "duplicate key in JSON evidence")
    return result


def _report(raw, label):
    try:
        value = json.loads(raw, object_pairs_hook=_unique_object)
    except ValueError:
        raise VerificationError(f"{label}: invalid JSON") from None
    _require(isinstance(value, dict), f"{label}: expected an object")
    return value


def _fields(row, keys, label):
    _require(isinstance(row, dict) and set(row) == set(keys), f"{label}: wrong fields")
    return row


def _extent(row, size_key, pc, size, label):
    _require(type(row["pc"]) is int and row["pc"] == pc
             and type(row[size_key]) is int and row[size_key] == size,
             f"{label}: extent does not match ELF")


def _span(raw, offset, size):
    _require(0 <= offset <= len(raw) and 0 <= size <= len(raw) - offset,
             "ELF region is out of file bounds")
    return raw[offset:offset + size]


def _name(strings, offset):
    end = strings.find(b"\0", offset)
    _require(0 <= offset <= end, "invalid ELF string-table index")
    return strings[offset:end]


class _Elf32:
    """Read only the supported, non-extended linked ELF32 table layout."""

    def __init__(self, raw):
        self.raw = raw
        fields = _ELF_HEADER.unpack(_span(raw, 0, _ELF_HEADER.size))
        ident, kind, machine, version, _, _, shoff, flags, ehsize, _, _, shsize, n, names = fields
        _require(ident[:7] == b"\x7fELF\x01\x01\x01" and (kind, machine, version) == (2, 243, 1)
                 and (flags & 0xE) == 0, "expected a little-endian RV32/ILP32 executable")
        _require(ehsize == _ELF_HEADER.size and shoff >= ehsize
                 and shsize == _SECTION_HEADER.size and 0 < names < n < 0xFF00,
                 "unsupported ELF section table")
        self.headers = [_Section(*fields) for fields in _SECTION_HEADER.iter_unpack(
            _span(raw, shoff, n * shsize))]
        strings = self._strings(names)
        self.names = [_name(strings, row.name) for row in self.headers]

    def contents(self, row):
        return _span(self.raw, row.offset, row.size)

    def _strings(self, index):
        _require(0 < index < len(self.headers) and self.headers[index].kind == 3,
                 "missing ELF string table")
        return self.contents(self.headers[index])

    def section(self, name):
        found = [i for i, key in enumerate(self.names) if key == name.encode("ascii")]
        _require(len(found) == 1, f"expected exactly one ELF section {name}")
        index = found[0]
        return index, self.headers[index]

    def symbols(self, names):
        _, table = self.section(".symtab")
        _require(table.kind == 2 and table.entsize == _SYMBOL.size
                 and table.size % table.entsize == 0, "invalid ELF symbol table")
        strings = self._strings(table.link)
        wanted = {name.encode("ascii"): name for name in names}
        found = {}
        for off, pc, size, info, _, index in _SYMBOL.iter_unpack(self.contents(table)):
            name = wanted.get(_name(strings, off))
            if name is not None:
                _require(name not in found, f"duplicate ELF symbol {name}")
                found[name] = (pc, size, info & 0xF, index)
        _require(set(found) == set(names), "ELF is missing required W30 symbols")
        return found


def _flag_leaf(pc, body, read):
    # The complete leaf must be a fixed base, one 32-bit access, and c.jr ra.
    # Resolve the address locally, but do not report it or the raw instructions.
    label = "w30_flag_read" if read else "w30_flag_store"
    _require(len(body) == 10, f"{label}: unexpected leaf length")
    high, memory, ret = struct.unpack("<IIH", body)
    op = high & 0x7F
    base = (high >> 7) & 31
    caller_saved = {5, 6, 7, *range(10, 18), *range(28, 32)}
    _require(op in (0x37, 0x17) and base in caller_saved and (read or base != 10),
             f"{label}: expected locally materialized base without input clobber")
    _require(((memory >> 15) & 31) == base and ret == 0x8082,
             f"{label}: wrong access base register or return")
    encoding = (memory & 0x7F, (memory >> 12) & 7)
    if read:
        _require(encoding == (0x03, 4) and ((memory >> 7) & 31) == 10,
                 f"{label}: expected lbu to a0")
        imm12 = memory >> 20
        mnemonic, effect = "lbu", "zero-extend byte into a0"
    else:
        _require(encoding == (0x23, 0) and ((memory >> 20) & 31) == 10,
                 f"{label}: expected sb from a0")
        imm12 = ((memory >> 25) << 5) | ((memory >> 7) & 31)
        mnemonic, effect = "sb", "store low byte of a0"
    displacement = (imm12 ^ 0x800) - 0x800
    address = ((high & 0xFFFFF000) + (pc if op == 0x17 else 0) + displacement) & 0xFFFFFFFF
    return address, {"mnemonic": mnemonic, "effect": effect, "width_bytes": 1,
                     "instruction_bytes": 4, "offset_in_leaf": 4}


def _verify_linked(pair_raw, linked_raw, elf_raw):
    pair = _report(pair_raw, "PAIR")
    linked = _fields(_report(linked_raw, "LINKED"), ("elf", "pair", "physical", "symbols"), "LINKED")
    build = pair.get("build")
    _require(isinstance(build, dict), "PAIR.build: expected an object")
    _require(pair.get("physical") is False and pair.get("production_selected") is False
             and linked["physical"] is False, "expected offline non-production reports")
    pair_hash, elf_hash = _digest(pair_raw), _digest(elf_raw)
    _require(linked["pair"] == pair_hash, "LINKED does not pin the supplied PAIR file")
    _require(linked["elf"] == build.get("elf") == elf_hash, "ELF hash disagrees with PAIR or LINKED")

    elf = _Elf32(elf_raw)
    sections = {}
    section_rows = _fields(build.get("sections"), set(_SYMBOL_SECTION.values()), "PAIR sections")
    for name, row in section_rows.items():
        _fields(row, ("pc", "bytes", "sha256"), f"PAIR {name}")
        index, section = elf.section(name)
        _require(section.kind == 1 and (section.flags & 7) == 6,
                 f"{name}: expected allocated executable bytes")
        _extent(row, "bytes", section.pc, section.size, f"PAIR {name}")
        contents = elf.contents(section)
        _require(row["sha256"] == _digest(contents), f"{name}: section hash disagrees with PAIR")
        sections[name] = (index, section.pc, contents)

    pair_rows = _fields(build.get("symbols"), _SYMBOL_SECTION, "PAIR symbols")
    linked_rows = _fields(linked["symbols"], _SYMBOL_SECTION, "LINKED symbols")
    bodies, extents = {}, {}
    for name, (pc, size, kind, index) in elf.symbols(_SYMBOL_SECTION).items():
        pair_row = _fields(pair_rows[name], ("pc", "bytes"), f"PAIR {name}")
        row = _fields(linked_rows[name], ("pc", "elf_bytes", "analyzed_bytes", "assembly", "evidence"),
                      f"LINKED {name}")
        _extent(pair_row, "bytes", pc, size, f"PAIR {name}")
        _extent(row, "elf_bytes", pc, size, f"LINKED {name}")
        analyzed = row["analyzed_bytes"]
        # Ghidra's shorter extent after the stationary forward jump is not allocation.
        _require(type(analyzed) is int and 0 < analyzed <= size
                 and analyzed == _SHORT_ANALYSIS.get(name, size), f"LINKED {name}: wrong analyzed extent")
        _require(isinstance(row["assembly"], str) and _SHA256.fullmatch(row["assembly"])
                 and isinstance(row["evidence"], str) and row["evidence"].startswith("ev_")
                 and _SHA256.fullmatch(row["evidence"][3:]), f"LINKED {name}: malformed evidence identifiers")
        expected_index, section_pc, contents = sections[_SYMBOL_SECTION[name]]
        _require(index == expected_index and pc % 2 == 0 and size % 2 == 0,
                 f"{name}: wrong ELF section or alignment")
        if _SYMBOL_SECTION[name] == ".sc_text":
            _require(kind == 2, f"{name}: expected an ELF function symbol")
        bodies[name] = (pc, _span(contents, pc - section_pc, size))
        extents[name] = {"elf_bytes": size, "analyzed_bytes": analyzed}

    read_address, read = _flag_leaf(*bodies["w30_flag_read"], read=True)
    store_address, store = _flag_leaf(*bodies["w30_flag_store"], read=False)
    _require(read_address == store_address, "flag read and store do not resolve to the same fixed byte")
    return {"elf_sha256": elf_hash, "pair_sha256": pair_hash, "extents": extents,
            "read": read, "store": store, "same_fixed_byte": True}


class _Hosted:
    def __init__(self, path, label):
        try:
            self.lib = ctypes.CDLL(str(path), mode=ctypes.RTLD_LOCAL)
            self.byte = ctypes.c_uint8.in_dll(self.lib, "w30_force_value")
            self.store = self.lib.w30_flag_store
            self.store.argtypes, self.store.restype = (ctypes.c_uint32,), None
            self.read = self.lib.w30_flag_read
            self.read.argtypes, self.read.restype = (), ctypes.c_uint32
            self.band = self.lib.w30_band_line
            self.band.argtypes, self.band.restype = (), ctypes.c_uint32
        except (OSError, AttributeError, ValueError):
            raise VerificationError(f"{label}: cannot bind hosted scalar ABI") from None


def _verify_hosted():
    labels = ("W30_PROPOSAL_LIB", "W30_FIRMWARE_LIB")
    paths = tuple(_setting(label).resolve() for label in labels)
    _require(all(path.is_file() for path in paths), "missing assigned hosted shared library")
    _require(not paths[0].samefile(paths[1]), "hosted libraries must be distinct files")
    proposal, firmware = libraries = tuple(_Hosted(path, label) for path, label in zip(paths, labels))
    _require(ctypes.addressof(proposal.byte) != ctypes.addressof(firmware.byte),
             "hosted libraries share the same flag storage")

    def bytes_now():
        return proposal.byte.value, firmware.byte.value

    def expect_flags(wanted):
        _require(bytes_now() == wanted, "wrong hosted flag bytes")
        for library, bit in zip(libraries, wanted):
            _require(library.read() == bit, "hosted read does not reflect its own named byte")
            _require(bytes_now() == wanted, "hosted read changed flag storage")

    original = bytes_now()
    bits = (0, 1)
    _require(all(bit in bits for bit in original), "non-boolean initial hosted storage")
    line = 0x232B
    try:
        expect_flags(original)
        for bit in bits:
            other = 1 - bit
            for i, library in enumerate(libraries):
                # Seed both named bytes without the store export. Then change only
                # one side through its export, observing both sides before/after.
                proposal.byte.value = firmware.byte.value = other
                expect_flags((other, other))
                library.store(bit)
                wanted = (bit, other) if i == 0 else (other, bit)
                expect_flags(wanted)
                for side in libraries:
                    _require(side.band() == line, "wrong hosted band diagnostic line")
                    expect_flags(wanted)
    finally:
        proposal.byte.value, firmware.byte.value = original
    return {"boolean_values": list(bits), "isolated_storage": True, "band_line": line}


def check() -> dict:
    """Fail on missing/inconsistent required evidence; return no private bytes or addresses."""
    linked = _verify_linked(*_inputs())
    hosted = _verify_hosted()
    return {
        "hosted": hosted,
        "linked": linked,
        "nominal_runtime_accesses": {
            "status": "unavailable",
            "reason": "No complete paired nominal flag-access records in the assigned inputs",
        },
    }


if __name__ == "__main__":
    print(json.dumps(check(), sort_keys=True))
