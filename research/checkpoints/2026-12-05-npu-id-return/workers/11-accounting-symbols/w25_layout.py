#!/usr/bin/env python3
"""Verify and account for W25's ELF sections in two offline raw CODE images."""

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import struct


class LayoutError(ValueError):
    """The evidence or a compared input failed validation."""


RV_END = 1 << 32
PUBLIC = 0x84004B96
HOOK = 0x84004BAA
EPILOGUE = 0x84004C04
WINDOW, LIMIT = 0x84058C00, 0x84059000
NATIVE = {
    "native_pop_id": 0x84004C16,
    "native_acquire": 0x840064B4,
    "native_release": 0x8400651C,
    "hart_id": 0x84004212,
}


@dataclass(frozen=True, order=True)
class Span:
    start: int
    end: int

    @property
    def size(self):
        return self.end - self.start

    def contains(self, other):
        return self.start <= other.start <= other.end <= self.end

    def intersects(self, other):
        return self.start < other.end and other.start < self.end

    def record(self):
        return dict(pc=self.start, end=self.end, bytes=self.size)


@dataclass(frozen=True)
class Pin:
    name: str
    span: Span
    sha256: str


# s3 build.code (W24 candidate), NOT build.parent_code (W23).
W24_CODE_SHA256 = "493f96396713f8d23fd77ad17dc2e40a56a23624f64b88642cc1c4ea784123ab"
W24_SECTIONS = (
    Pin(".outer_entry", Span(0x84009DA4, 0x84009DA8),
        "a17282145cddbbb5eb4b4963a04b733f24c17af528c1e3d16b6c2df25808c3f4"),
    Pin(".outer_dispatch", Span(0x84058800, 0x84058814),
        "09827680434b254810917ef5f8793b96a617874ea3215333a81a317c4842cf7c"),
    Pin(".outer_text", Span(0x84058814, 0x840589FE),
        "a0565088b5f472e26240f389f9d5e76a59e6c0873a03c7a2f45733be92075690"),
)
W24_CALLERS = (0x8400ED8E, 0x8400EDD8)
W24_PUBLIC = 0x84009DA4
ENTRY_WORD = Span(HOOK, HOOK + 4)
RESERVED = Span(WINDOW, LIMIT)
ROLES = ("entry", "selector", "c")


def _need(condition, message):
    if not condition:
        raise LayoutError(message)


def _keys(obj, names, label):
    _need(isinstance(obj, dict) and set(obj) == set(names.split()), f"wrong fields: {label}")


def _list(obj, label):
    _need(isinstance(obj, list), f"expected array: {label}")
    return obj


def _label(value):
    _need(isinstance(value, str) and re.fullmatch(r"[!-~]+", value), "invalid name")
    return value


def _pc(pc):
    _need(type(pc) is int and 0 <= pc < RV_END and pc % 2 == 0, "invalid RV32 PC")
    return pc


def _pin(row):
    _keys(row, "name pc bytes sha256", "range")
    pc, length = _pc(row["pc"]), row["bytes"]
    _need(type(length) is int and 0 < length <= RV_END - pc and length % 2 == 0,
          "invalid executable range length")
    return Pin(_label(row["name"]), Span(pc, pc + length), row["sha256"])


def _hash(data, expected, label):
    _need(isinstance(expected, str) and re.fullmatch(r"[0-9a-f]{64}", expected),
          f"invalid SHA-256 pin: {label}")
    _need(hashlib.sha256(data).hexdigest() == expected, f"SHA-256 mismatch: {label}")


def _disjoint(spans, label):
    ordered = sorted(spans)
    for left, right in zip(ordered, ordered[1:]):
        _need(left.end <= right.start, f"overlap: {label}")


def _union(spans):
    merged = []
    for span in sorted(spans):
        if merged and span.start <= merged[-1].end:
            merged[-1] = Span(merged[-1].start, max(merged[-1].end, span.end))
        else:
            merged.append(span)
    return merged


def _subtract(span, masks):
    """Subtract a sorted union of half-open intervals from one interval."""
    start = span.start
    result = []
    for mask in masks:
        if mask.end <= start:
            continue
        if mask.start >= span.end:
            break
        if start < mask.start:
            result.append(Span(start, mask.start))
        start = max(start, mask.end)
        if start >= span.end:
            break
    if start < span.end:
        result.append(Span(start, span.end))
    return result


def _json_pairs(pairs):
    obj = {}
    for name, value in pairs:
        _need(name not in obj, f"duplicate JSON key: {name}")
        obj[name] = value
    return obj


def _bad_constant(value):
    raise LayoutError(f"invalid JSON constant: {value}")


def _manifest(blob, pin):
    _hash(blob, pin, "manifest")
    try:
        m = json.loads(blob.decode("utf-8"), object_pairs_hook=_json_pairs,
                       parse_constant=_bad_constant)
    except (ValueError, RecursionError) as exc:
        raise LayoutError(f"invalid manifest: {exc}") from exc
    fields = "schema raw_base elf_entry files sources sections metadata c_symbol public references aliases calls"
    if isinstance(m, dict) and m.get("schema") == 2:
        fields += " reference"
    _keys(m, fields, "manifest")
    _need(type(m["schema"]) is int and m["schema"] in (1, 2), "unsupported manifest schema")
    return m


def _source_pins(obj):
    _need(isinstance(obj, dict) and any(n.endswith(".c") for n in obj), "missing C source pin")
    for name in obj:
        _need(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", name), f"unsafe source basename: {name}")
    return obj


EHDR = struct.Struct("<16sHHIIIIIHHHHHH")
SHDR = struct.Struct("<10I")
SYM = struct.Struct("<IIIBBH")
ABS = 0xFFF1


@dataclass(frozen=True)
class Section:
    index: int
    typ: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int
    entsize: int


class Elf32:
    """Section-based reader for linked, little-endian RV32 ET_EXEC only."""

    def __init__(self, data):
        self.data = data
        _need(len(data) >= EHDR.size, "truncated ELF header")
        (ident, typ, machine, version, self.entry, phoff, shoff, _, ehsize,
         phent, phnum, shent, shnum, shstr) = EHDR.unpack_from(data)
        _need(ident[:7] == b"\x7fELF\x01\x01\x01" and (typ, machine, version) == (2, 243, 1),
              "expected linked little-endian RV32 ELF")
        _need(ehsize == EHDR.size and shent == SHDR.size and 0 < shstr < shnum < 0xFF00,
              "invalid ELF section table header (extended indexes unsupported)")
        file_spans = [Span(0, ehsize), self._bounds(shoff, shnum * shent, "section table")]
        if phnum:
            _need(phent == 32 and phnum < 0xFFFF, "invalid ELF program table header")
            file_spans.append(self._bounds(phoff, phnum * phent, "program table"))
        else:
            _need(phoff == 0 and phent in (0, 32), "invalid empty ELF program table")
        headers = list(SHDR.iter_unpack(self._read(shoff, shnum * shent, "section table")))
        _need(not any(headers[0]) and headers[shstr][1] == 3, "invalid ELF null or name section")
        names = self._strings(headers[shstr][4], headers[shstr][5])
        self.sections = {}
        self.by_index = {}
        for i, (nm, typ, flags, addr, off, size, link, _, align, ent) in enumerate(headers[1:], 1):
            name = self._string(names, nm)
            _need(name and name not in self.sections, "empty or duplicate ELF section name")
            _need(typ != 0 and align & (align - 1) == 0, f"invalid section header: {name}")
            if flags & 2:
                _need(addr + size <= RV_END and (not align or addr % align == 0),
                      f"invalid allocated ELF extent: {name}")
            if typ != 8:  # SHT_NOBITS has no file bytes; never an approved payload.
                extent = self._bounds(off, size, name)
                if size:
                    file_spans.append(extent)
            sec = Section(i, typ, flags, addr, off, size, link, ent)
            self.sections[name] = self.by_index[i] = sec
        _disjoint(file_spans, "ELF file ranges")

    def _bounds(self, off, size, label):
        _need(0 <= off <= off + size <= len(self.data), f"out of ELF file: {label}")
        return Span(off, off + size)

    def _read(self, off, size, label):
        span = self._bounds(off, size, label)
        return self.data[span.start:span.end]

    def _strings(self, off, size):
        table = self._read(off, size, "string table")
        _need(table[:1] == table[-1:] == b"\0", "invalid ELF string table")
        return table

    @staticmethod
    def _string(table, offset):
        end = table.find(b"\0", offset)
        _need(0 <= offset <= end, "out of ELF string table")
        try:
            return table[offset:end].decode("ascii")
        except UnicodeDecodeError as exc:
            raise LayoutError("non-ASCII ELF name") from exc

    def contents(self, sec):
        _need(sec.typ != 8, "ELF section has no file contents")
        return self._read(sec.offset, sec.size, "section contents")

    def symbols(self):
        tabs = [name for name, sec in self.sections.items() if sec.typ == 2]
        _need(tabs == [".symtab"], "expected one ELF .symtab")
        tab = self.sections[".symtab"]
        strings = self.by_index.get(tab.link)
        _need(strings is not None and strings.typ == 3 and tab.entsize == SYM.size
              and tab.size >= SYM.size and tab.size % SYM.size == 0, "invalid ELF symbol table")
        data = self.contents(tab)
        _need(not any(data[:SYM.size]), "invalid null ELF symbol")
        names = self._strings(strings.offset, strings.size)
        result = {}
        for nm, va, length, info, _, index in SYM.iter_unpack(data):
            _need(index in (0, ABS) or index in self.by_index, "unsupported ELF symbol index")
            name = self._string(names, nm)
            result.setdefault(name, []).append((va, length, info & 15, index))
        return result


def _section_set(elf, payload_names, metadata, *, reference=False):
    metadata = [_label(n) for n in _list(metadata, "metadata")]
    names = list(payload_names) + metadata
    _need(len(names) == len(set(names)) and set(names) == set(elf.sections), "unexpected ELF section set")
    for name in metadata:
        sec = elf.sections[name]
        # Some linkers retain the assembly input's empty default .text when
        # its actual reference payload was put in a named output section.
        empty_text = reference and name == ".text" and (sec.typ, sec.flags, sec.size) == (1, 6, 0)
        _need(not sec.flags & 6 or empty_text, f"unexpected allocated or executable section: {name}")


def _payload(elf, name, span):
    sec = elf.sections[name]
    _need((sec.typ, sec.flags, sec.addr, sec.size) == (1, 6, span.start, span.size),
          f"wrong ELF section type, permissions or exact range: {name}")
    return sec, elf.contents(sec)


def _symbol(symbols, name):
    matches = symbols.get(name, [])
    _need(len(matches) == 1, f"missing or ambiguous ELF symbol: {name}")
    return matches[0]


def _signed(value, width):
    sign = 1 << (width - 1)
    return (value ^ sign) - sign


def _jal(word, pc, rd):
    if word & 0xFFF != (rd << 7) | 0x6F:
        return None
    imm = ((word >> 31) << 20) | ((word >> 20) & 0x7FE) | ((word >> 9) & 0x800) | (word & 0xFF000)
    return (pc + _signed(imm, 21)) % RV_END


def _linked_target(kind, span, data):
    if kind == "jal":
        return _jal(struct.unpack("<I", data)[0], span.start, 1)
    hi, lo = struct.unpack("<II", data)
    reg = (hi >> 7) & 31
    if hi & 0x7F != 0x17 or not reg or lo & 0x7FFF != 0xE7 or (lo >> 15) & 31 != reg:
        return None
    return (span.start + (hi & 0xFFFFF000) + _signed(lo >> 20, 12)) & 0xFFFFFFFE


def _call_records(rows, parts, raw, at, parent, child):
    fixed = [dict(pc=pc, target=W24_PUBLIC, kind="jal") for pc in W24_CALLERS]
    result, spans = [], []
    for row in fixed + _list(rows, "calls"):
        _keys(row, "pc target kind", "call")
        pc, target, kind = _pc(row["pc"]), _pc(row["target"]), row["kind"]
        _need(kind in ("jal", "auipc_jalr"), "unsupported linked call encoding")
        span = Span(pc, pc + (4 if kind == "jal" else 8))
        _need(raw.contains(Span(target, target + 2)) and span.end < RV_END, "call outside raw CODE")
        hits = [role for role in parts if parts[role].span.intersects(span)]
        _need(not hits or len(hits) == 1 and parts[hits[0]].span.contains(span), "call crosses section boundary")
        data = at(child, span)
        _need(_linked_target(kind, span, data) == target, f"wrong linked call at {pc:#x}")
        if not hits:
            _need(at(parent, span) == data, f"changed stationary call at {pc:#x}")
        spans.append(span)
        result.append(dict(**span.record(), kind=kind, target=target, link=span.end,
                           owner=hits[0] if hits else "inherited", additional_implementation_bytes=0))
    _disjoint(spans, "linked call annotations")
    return result


def _verify(m, manifest_pin, parent, child, elf_blob, sources, reference_elf=None):
    files = m["files"]
    separate = m["schema"] == 2
    _need(separate == (reference_elf is not None), "reference ELF required only for schema 2")
    _keys(files, "parent_code child_code elf" + (" reference_elf" if separate else ""), "files")
    _need(files["parent_code"] == W24_CODE_SHA256, "not the pinned W24 parent CODE")
    blobs = [("parent_code", parent), ("child_code", child), ("elf", elf_blob)]
    if separate:
        blobs.append(("reference_elf", reference_elf))
    for name, blob in blobs:
        _hash(blob, files[name], name)
    pins = _source_pins(m["sources"])
    _need(sources.keys() == pins.keys(), "source file set mismatch")
    for name, pin in sorted(pins.items()):
        _hash(sources[name], pin, f"source {name}")

    base = _pc(m["raw_base"])
    _need(0 < len(parent) == len(child) <= RV_END - base, "invalid raw CODE lengths")
    raw = Span(base, base + len(parent))

    def at(code, span):
        _need(raw.contains(span), f"range outside raw CODE: [{span.start:#x}, {span.end:#x})")
        return code[span.start - base:span.end - base]

    _keys(m["sections"], "entry selector c", "sections")
    parts = {role: _pin(m["sections"][role]) for role in ROLES}
    _disjoint([pin.span for pin in parts.values()], "W25 section VMAs")
    entry, selector, c = (parts[role].span for role in ROLES)
    _need(entry == ENTRY_WORD, "W25 entry must cover exactly the four-byte hook")
    _need(selector.start == WINDOW and selector.end <= c.start
          and RESERVED.contains(selector) and RESERVED.contains(c), "W25 selector or C outside window")
    _need(at(parent, RESERVED) == bytes(RESERVED.size), "W25 parent window is not zero")

    elf = Elf32(elf_blob)
    _need(elf.entry == _pc(m["elf_entry"]), "wrong ELF entry")
    _section_set(elf, (p.name for p in parts.values()), m["metadata"])

    targets, sections = {}, {}

    def bind(pin, section_index=ABS):
        _need(pin.name not in targets, f"duplicate canonical name: {pin.name}")
        targets[pin.name] = (pin.span, section_index)

    for role, p in parts.items():
        sec, data = _payload(elf, p.name, p.span)
        _hash(data, p.sha256, p.name)
        _need(data == at(child, p.span), f"ELF/raw mismatch: {p.name}")
        _need(any(data), f"empty executable content: {p.name}")
        bind(p, sec.index)
        differences = sum(a != b for a, b in zip(at(parent, p.span), data))
        sections[role] = dict(name=p.name, **p.span.record(), sha256=p.sha256, different_bytes=differences)

    before = struct.unpack("<I", at(parent, entry))[0]
    after = struct.unpack("<I", at(child, entry))[0]
    _need(before & 0x7F == 3 and (before >> 12) & 7 in (1, 5), "W25 hook preimage is not a halfword load")
    _need(_jal(after, HOOK, 0) == WINDOW, "W25 hook is not a no-link jump to the selector")

    symbols = elf.symbols()
    body = _label(m["c_symbol"])
    c_index = elf.sections[parts["c"].name].index
    _need(_symbol(symbols, body) == (c.start, c.size, 2, c_index), "wrong C function symbol or exact extent")
    bind(Pin(body, c, parts["c"].sha256), c_index)
    if separate:
        for role, name in (("entry", "w25_after_acquire"), ("selector", "w25_select")):
            p = parts[role]
            _need(_symbol(symbols, name) == (p.span.start, p.span.size, 2, elf.sections[p.name].index),
                  f"wrong W25 function symbol or exact extent: {name}")

    public = _pin(m["public"])
    _need(public.name == "native_put_id" and public.span.start == PUBLIC
          and EPILOGUE + 2 <= public.span.end <= NATIVE["native_pop_id"], "invalid public frame extent")
    if separate:
        ref = m["reference"]
        _keys(ref, "section elf_entry metadata child_sha256", "reference ELF")
        ref_elf = Elf32(reference_elf)
        _need(ref_elf.entry == _pc(ref["elf_entry"]), "wrong reference ELF entry")
        ref_name = _label(ref["section"])
        _section_set(ref_elf, [ref_name], ref["metadata"], reference=True)
        _, original = _payload(ref_elf, ref_name, public.span)
        _need(original == at(parent, public.span), "reference ELF/parent CODE mismatch")

    layers = [("inherited_w24", W24_SECTIONS), ("public_frame", (public,))]
    layer_names = {label for label, _ in layers}
    native_spans = {}
    for row in _list(m["references"], "references"):
        _keys(row, "layer functions", "reference layer")
        label = _label(row["layer"])
        _need(label not in layer_names, "duplicate reference layer")
        layer_names.add(label)
        functions = [_pin(obj) for obj in _list(row["functions"], "functions")]
        _need(functions, "empty reference layer")
        layers.append((label, functions))
        for p in functions:
            if p.name in NATIVE:
                _need(p.span.start == NATIVE[p.name], f"wrong native reference PC: {p.name}")
                native_spans[p.name] = p.span
    # Schema 2 independently bounds the public function; do not invent extents
    # for native callees just because their entry PCs are known.
    _need(separate or native_spans.keys() == NATIVE.keys(), "missing native reference function(s)")
    _disjoint([public.span, *native_spans.values()], "distinct native functions")

    covered = _union([entry, selector, c])
    references, stationary_bytes = [], 0
    for layer, functions in layers:
        _disjoint([p.span for p in functions], layer)
        for p in sorted(functions, key=lambda p: p.span):
            bind(p)
            patched = layer == "public_frame"
            _need(not p.span.intersects(RESERVED) and (patched or not p.span.intersects(entry)),
                  f"reference overlaps the W25 patch: {p.name}")
            _hash(at(parent, p.span), p.sha256, f"reference {p.name}")
            retained = _subtract(p.span, [entry]) if patched else [p.span]
            net = []
            for span in retained:
                _need(at(parent, span) == at(child, span), f"stationary reference mismatch: {p.name}")
                net.extend(_subtract(span, covered))
            retained_n, net_n = sum(s.size for s in retained), sum(s.size for s in net)
            stationary_bytes += net_n
            covered = _union([*covered, *net])
            references.append(dict(layer=layer, name=p.name, **p.span.record(), parent_sha256=p.sha256,
                                   replaced_bytes=p.span.size - retained_n, overlap_bytes=retained_n - net_n,
                                   stationary=[s.record() for s in retained], net=[s.record() for s in net],
                                   net_bytes=net_n))
    if separate:
        _hash(at(child, public.span), ref["child_sha256"], "candidate public frame")

    # Check all gaps and the entire tail, not just selected negative-control PCs.
    cursor = base
    for span in sorted((entry, selector, c)) + [Span(raw.end, raw.end)]:
        gap = Span(cursor, span.start)
        _need(at(parent, gap) == at(child, gap), f"raw CODE change outside W25 sections near {cursor:#x}")
        cursor = span.end

    _need(isinstance(m["aliases"], dict), "expected aliases mapping")
    aliases = []
    for name, target in sorted(m["aliases"].items()):
        _label(name)
        if separate and type(target) is int:
            pc = _pc(target)
            point = Span(pc, pc + 2)
            _need(public.span.contains(point) and not entry.intersects(point)
                  and _symbol(symbols, name) == (pc, 0, 0, ABS), f"wrong continuation alias: {name}")
            aliases.append(dict(name=name, target=public.name, pc=pc, symbol_bytes=0,
                                additional_implementation_bytes=0))
            continue
        _need(_label(target) in targets and name != body, f"invalid alias target or name: {name}")
        span, index = targets[target]
        va, length, typ, shndx = _symbol(symbols, name)
        _need(va == span.start and length in (0, span.size) and typ in (0, 2) and shndx in (ABS, index),
              f"wrong alias address, extent or section: {name}")
        aliases.append(dict(name=name, target=target, pc=va, symbol_bytes=length,
                            additional_implementation_bytes=0))

    calls = _call_records(m["calls"], parts, raw, at, parent, child)
    w25_bytes = entry.size + selector.size + c.size
    report = dict(schema=m["schema"], manifest_sha256=manifest_pin, files=files, sources=pins,
                  raw=raw.record(), elf_entry=elf.entry, c_symbol=body, sections=sections,
                  references=references, aliases=aliases, calls=calls,
                  totals=dict(changed_entry_bytes=entry.size, selector_glue_bytes=selector.size,
                              new_executable_c_bytes=c.size, w25_footprint_bytes=w25_bytes,
                              different_raw_bytes=sum(r["different_bytes"] for r in sections.values()),
                              unique_stationary_bytes=stationary_bytes,
                              unique_accounted_bytes=w25_bytes + stationary_bytes))
    if separate:
        frame = next(row for row in references if row["layer"] == "public_frame")
        report["reference_elf"] = dict(section=ref_name, child_sha256=ref["child_sha256"],
                                       retained_bytes=sum(s["bytes"] for s in frame["stationary"]), **frame)
    return report


def verify(manifest, manifest_sha256, parent_code, child_code, elf, sources, *, reference_elf=None):
    """Compare byte snapshots; schema 2 also binds a separate public-reference ELF."""
    return _verify(_manifest(manifest, manifest_sha256), manifest_sha256, parent_code, child_code, elf,
                   sources, reference_elf)


def _read_regular(path):
    _need(path.is_file(), f"not a regular input file: {path}")
    return path.read_bytes()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ("manifest", "parent-code", "child-code", "elf", "source-dir"):
        ap.add_argument("--" + name, type=Path, required=True)
    ap.add_argument("--reference-elf", type=Path, help="separate original public frame for schema 2")
    ap.add_argument("--manifest-sha256", required=True, help="trusted digest of the exact manifest file")
    args = ap.parse_args(argv)
    try:
        m = _manifest(_read_regular(args.manifest), args.manifest_sha256)
        sources = {}
        for name in _source_pins(m["sources"]):
            path = args.source_dir / name
            _need(not path.is_symlink(), f"source is a symlink: {name}")
            sources[name] = _read_regular(path)
        reference = None if args.reference_elf is None else _read_regular(args.reference_elf)
        report = _verify(m, args.manifest_sha256, _read_regular(args.parent_code),
                         _read_regular(args.child_code), _read_regular(args.elf), sources, reference)
    except (LayoutError, OSError) as exc:
        ap.exit(2, f"w25_layout: {exc}\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
