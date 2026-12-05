"""W28 role 11: offline, read-only verification of the supplied snapshots."""
from __future__ import annotations

import hashlib
import json
import os
import re
import struct
from dataclasses import dataclass
from pathlib import Path

import preserved as p

VerificationError = p.VerificationError
_require = p._require
_cut = p._cut

# Public receipt anchors (s4-s6), not input parameters or a new pin format.
PAIR_SHA = "27e83285122c8b62ac5746627b1935bfb08b942345d7dd639328b024ff5c1d9f"
CODE_SHA = "7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c"
LOCK_SHA = "fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105"
MANIFEST_SHA = "52d0b81ef8709eec0b7b8990a659ae3c6e0495661ed256e3e5ea199e2daf1f54"
SIDES = ("selected", "parent", "child")
INHERITED = {
    "W25": (".return_hook", ".return_select", ".return_text"),
    "W26": (".hook_reset", ".hook_small", ".hook_regular", ".hook_zero", ".pool_routes", ".pool_text"),
    "W27": (".put_hook", ".put_select", ".put_text"),
}
SETUP = {".setup_leaf": 66, ".setup_builder": 212, ".setup_routes": 952, ".setup_text": 82}
STATIONARY = (".setup_leaf", ".setup_builder")


@dataclass(frozen=True)
class Snapshot:
    code: bytes  # the single supplied copied CODE view, not a fabricated second copy
    raw_data: bytes
    runtime_data: bytes


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _read(path, label, limit=p.MAX_LOCK):
    return p._read_local(path, limit, label)


def _path(key):
    try:
        return Path(os.environ[key]).resolve(strict=True)
    except (KeyError, OSError, RuntimeError, ValueError):
        raise VerificationError(f"missing or unreadable input {key}") from None


def _document(raw, label):
    try:
        doc = json.loads(raw, object_pairs_hook=p._unique)
    except (ValueError, RecursionError):
        raise VerificationError(f"{label}: invalid JSON or duplicate key") from None
    _require(isinstance(doc, dict), f"{label}: expected a JSON object")
    return doc


def _receipts():
    dirs = {version: _path(f"{version}_HERE") for version in ("W28", "W27", "W26")}
    dirs["W25"] = dirs["W26"].parent / "2026-12-05-npu-id-return"
    here = dirs["W28"]
    root = here.parents[2]
    ordering = _document(_read(here / "ORDERING.json", "ORDERING"), "ORDERING")
    production = _document(_read(here / "PRODUCTION.json", "PRODUCTION"), "PRODUCTION")
    _require(ordering["pair"] == PAIR_SHA, "ORDERING: wrong W28 PAIR identity")
    pairs = {}
    pin = PAIR_SHA
    for generation, folder in dirs.items():
        raw = _read(folder / "PAIR.json", generation + " PAIR")
        p._digest(raw, pin, generation + " PAIR")
        doc = pairs[generation] = _document(raw, generation + " PAIR")
        build = doc["build"]
        _require(build["manifest"] == production["raw"]["manifest.json"] == MANIFEST_SHA,
                 generation + ": firmware manifest tie-back")
        _require(build["source_lock"] == production["lock"] == LOCK_SHA,
                 generation + ": source-lock tie-back")
        pin = build["parent"]
    for child, parent in zip(dirs, tuple(dirs)[1:]):
        a, b = pairs[child]["build"], pairs[parent]["build"]
        _require((a["parent_code"], a["parent_data"]) == (b["code"], b["data"]),
                 child + ": build parent is not " + parent)
    _require(pairs["W28"]["build"]["code"] == CODE_SHA, "W28: wrong CODE identity")
    lock_raw = _read(root / "firmware" / "source-lock.json", "source lock")
    p._digest(lock_raw, LOCK_SHA, "source lock")
    return dirs, root, pairs, ordering, production, _document(lock_raw, "source lock")


def _snapshots():
    paths = {side: {kind: _path(f"W28_{side.upper()}_{kind}")
                    for kind in ("CODE", "RAW_DATA", "RUNTIME_DATA")} for side in SIDES}
    snapshots = {side: Snapshot(*(_read(path, f"{side} {kind}", p.MAX_IMAGE)
                                  for kind, path in files.items()))
                 for side, files in paths.items()}
    return snapshots, paths


def _identities(pairs, order, production):
    w28, w27 = pairs["W28"], pairs["W27"]
    # W28's loader row named 'parent' is the production-selected pair, NOT W27.
    identities = {}
    for side, row, build_code, build_data in (
        ("selected", w28["loader"]["rows"]["parent"], production["raw"]["CODE.bin"],
         production["raw"]["DATA.bin"]),
        ("parent", w27["loader"]["rows"]["candidate"], w27["build"]["code"], w27["build"]["data"]),
        ("child", w28["loader"]["rows"]["candidate"], w28["build"]["code"], w28["build"]["data"]),
    ):
        ordering = order["cohorts"][side]
        _require(row["checked_pair"] is True and row["copies"] == 2 and row["result"] == 0,
                 f"{side}: not a successful paired-copy receipt")
        _require(row["code"] == row["copied"] == build_code == ordering["code"] and
                 row["data"] == build_data and row["runtime_data"] == ordering["runtime_data"],
                 f"{side}: copied CODE / raw DATA / runtime DATA receipt mismatch")
        identities[side] = p.Identity(row["copied"], row["data"], row["runtime_data"])
    return identities


def _verify_snapshot(side, snapshot, expected):
    p._digest(snapshot.code, expected.code, side + " copied CODE")
    p._digest(snapshot.raw_data, expected.data, side + " raw DATA")
    p._digest(snapshot.runtime_data, expected.runtime_data, side + " runtime DATA")
    return {"copied_code": expected.code, "raw_data": expected.data, "runtime_data": expected.runtime_data}


def _verify_ordering(snapshots, ordering):
    pcs = [ordering[key] for key in ("first_fence", "owner_store", "second_fence")]
    _require(tuple(pcs) == p.RX_ORDER, "ORDERING: wrong RX sites")
    selected = p._ordering(snapshots["selected"].code, "selected")
    # s5's fence_body covers the preamble and trailing jump as well as the
    # ten fence/store/fence bytes checked separately by p._ordering.
    body_pc, body_size = pcs[0] - 2, 16
    body_digests = {}
    for side in SIDES:
        code = snapshots[side].code
        subspan = p._ordering(code, side)
        _require(subspan == selected, f"{side}: RX fence/store/fence bytes differ from selected")
        label = side + " RX fence body"
        expected = ordering["cohorts"][side]["fence_body"]
        p._digest(_cut(code, body_pc, body_size, label), expected, label)
        body_digests[side] = expected
    return {
        "pcs": pcs, "bytes": len(selected), "sha256": _sha(selected), "sides": list(SIDES),
        "fence_body": {"pc": body_pc, "bytes": body_size, "sha256_by_side": body_digests},
    }


def _section(row):
    return p.Section(row["pc"], row["bytes"], row["sha256"])


def _verify_inherited(pairs, parent, child):
    for version, names in INHERITED.items():
        sections = pairs[version]["build"]["sections"]
        _require(set(sections) == set(names), version + ": unexpected callable section set")
        for name in names:
            section = _section(sections[name])
            label = version + " " + name
            p._section(parent, section, "parent " + label)
            p._section(child, section, "child " + label)
            _require(_cut(parent, section.pc, section.size, label) ==
                     _cut(child, section.pc, section.size, label), label + ": changed bytes")
    build = pairs["W26"]["build"]
    for name in ("reset", "small", "regular", "zero"):
        section = build["sections"][".hook_" + name]
        site = build["loops"][name]["site"]
        label = f"W26 {name} hook"
        _require(site == section["pc"] and section["bytes"] == 4, label + ": wrong extent")
        for side, code in (("parent", parent), ("child", child)):
            dest = p._jal_target(_cut(code, site, 4, label), site, side + " " + label)
            _require(dest == build["symbols"][f"w26_{name}_route"]["pc"],
                     f"{side} {label}: wrong route")
    return {version: list(names) for version, names in INHERITED.items()}


def _elf_sections(elf, wanted, label):
    """Read named executable PROGBITS sections from an ELF32 LE RISC-V file."""
    _require(len(elf) >= 52 and elf[:7] == b"\x7fELF\x01\x01\x01", label + ": expected ELF32 LE")
    h = struct.unpack_from("<16sHHIIIIIHHHHHH", elf)
    at, width, count, strings = h[6], h[11], h[12], h[13]
    _require(h[2] == 243 and width == 40 and 0 < strings < count <= 4096 and
             52 <= at <= len(elf) - width * count, label + ": invalid section table")

    def header(index):
        return struct.unpack_from("<10I", elf, at + width * index)

    def body(row):
        offset, size = row[4:6]
        _require(offset <= len(elf) and size <= len(elf) - offset, label + ": truncated section")
        return elf[offset:offset + size]

    table = header(strings)
    _require(table[1] == 3, label + ": invalid section-name table")
    names = body(table)
    wanted = {name.encode("ascii"): name for name in wanted}
    found = {}
    for i in range(1, count):
        row = header(i)
        end = names.find(b"\0", row[0])
        _require(end >= row[0], label + ": invalid section name")
        name = wanted.get(names[row[0]:end])
        if name is not None:
            _require(name not in found and row[1] == 1 and row[2] & 6 == 6,
                     f"{label}: duplicate or non-executable {name}")
            found[name] = (row[3], body(row))
    _require(len(found) == len(wanted), label + ": missing setup section")
    return found


def _verify_setup(build, snapshots):
    sections = build["sections"]
    _require({name: row["bytes"] for name, row in sections.items()} == SETUP, "W28: setup section sizes")
    leaf, builder = (_section(sections[name]) for name in STATIONARY)
    _require((leaf.pc, leaf.pc + leaf.size) == p.LEAF and
             (builder.pc, builder.pc + builder.size) == p.BUILDER, "W28: wrong stationary extents")
    for name in (".setup_routes", ".setup_text"):
        s = _section(sections[name])
        _require(p.WINDOW[0] <= s.pc < s.pc + s.size <= p.WINDOW[1], name + ": outside W28 window")
    elf_verified = []
    for side, variant, asset in (("selected", "stock", "W28_REFERENCE_ELF"),
                                 ("parent", "parent", "W28_PARENT_ELF"),
                                 ("child", "child", "W28_ELF")):
        stationary = build["stationary"][variant]
        wanted = sections if side == "child" else STATIONARY
        found = None
        if side == "child":
            _require(stationary["elf"] == build["elf"], "W28: child ELF receipt mismatch")
        if asset in os.environ:
            elf = _read(_path(asset), asset, p.MAX_IMAGE)
            p._digest(elf, stationary["elf"], asset)
            found = _elf_sections(elf, wanted, asset)
            elf_verified.append(side)
        for name in wanted:
            section = _section(sections[name])
            label = f"{side} {name}"
            digest = stationary["bodies"][name] if name in STATIONARY else section.sha256
            if side == "child":
                _require(digest == section.sha256, label + ": inconsistent section receipts")
            raw = _cut(snapshots[side].code, section.pc, section.size, label)
            p._digest(raw, digest, label + " copied CODE section")
            if found is not None:
                _require(found[name] == (section.pc, raw), label + ": copied CODE differs from ELF section")

    _require({"w28_" + key + "_route" for key in build["paths"]} == {name for name, _ in p.HOOKS},
             "W28: wrong setup path set")
    routes = _section(sections[".setup_routes"])
    code = snapshots["child"].code
    for name, expected_site in p.HOOKS:
        path = name.removeprefix("w28_").removesuffix("_route")
        site = build["paths"][path]["site"]
        symbol = build["symbols"][name]
        dst, size = symbol["pc"], symbol["bytes"]
        _require(site == expected_site and routes.pc <= dst < dst + size <= routes.pc + routes.size,
                 name + ": unexpected route extent")
        _require(p._jal_target(_cut(code, site, 4, name), site, name, rd=0) == dst,
                 name + ": wrong JAL target")
    return sections, elf_verified


def _changes(parent, child, sections):
    _require(len(parent) == len(child), "W28: CODE extent changed")
    spans = sorted((row["pc"], row["pc"] + row["bytes"], name) for name, row in sections.items())
    _require(all(p.BASE <= a < b <= p.BASE + len(child) for a, b, _ in spans) and
             all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), "W28: overlapping or invalid setup extents")
    counts = dict.fromkeys(sections, 0)
    for pc, (old, new) in enumerate(zip(parent, child), p.BASE):
        if old == new:
            continue
        for lo, hi, name in spans:
            if lo <= pc < hi:
                counts[name] += 1
                break
        else:
            raise VerificationError(f"unexpected W28 CODE delta at {pc:#010x}")
    return counts


def _named_files(root, names):
    """Only look for receipt-named files under the evidence/firmware roots."""
    for folder, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d not in ("workers", "__pycache__"))
        for name in sorted(names.intersection(files)):
            path = Path(folder, name)
            if not path.is_symlink() and path.is_file():
                yield path


def _fragments(pairs, dirs, firmware):
    report = {}
    for version, pair in pairs.items():
        build = pair["build"]
        expected = build["sources"] if version == "W28" else build["source"]
        unresolved = set(expected)
        for folder in (dirs[version], firmware):
            for path in _named_files(folder, unresolved):
                name = path.name
                if _sha(_read(path, f"{version} {name}")) == expected[name]:
                    unresolved.remove(name)
                elif folder == dirs[version] and path.parent == folder:
                    raise VerificationError(f"{version} {name}: SHA-256 mismatch")
            if not unresolved:
                break
        report[version] = {"byte_verified": sorted(set(expected) - unresolved),
                           "not_located_by_pin": sorted(unresolved)}
    return report


def _manifest(dirs, firmware, paths):
    # The receipt names manifest.json, but s1 does not require a separate path to it.
    neighbors = dict.fromkeys(path.parent / "manifest.json"
                              for files in paths.values() for path in files.values())
    for path in neighbors:
        if path.is_file() and not path.is_symlink():
            raw = _read(path, "firmware manifest")
            if _sha(raw) == MANIFEST_SHA:
                return _document(raw, "firmware manifest")
    for folder in (dirs["W28"], dirs["W27"], dirs["W26"], dirs["W25"], firmware):
        for path in _named_files(folder, {"manifest.json"}):
            raw = _read(path, "firmware manifest")
            if _sha(raw) == MANIFEST_SHA:
                return _document(raw, "firmware manifest")
    return None


# No caller-supplied packet pin. Use a named reservation in the authenticated
# metadata only. An unlabeled offset, a digest or a mere mention is not an extent.
def _key(value):
    return value.lower().replace("-", "_") if isinstance(value, str) else ""


def _space(value):
    value = _key(value)
    if value in ("code", "code.bin", ".text", "raw_code", "copied_code"):
        return "CODE"
    if value in ("data", "data.bin", ".data", "raw_data", "runtime_data"):
        return "DATA"
    return None


_LABELS = ("name", "component", "component_name", "id", "key", "label", "region",
           "section", "image", "file", "filename")
_START = ("pc", "start", "lo", "base", "addr", "address", "vaddr", "vma", "start_addr",
          "start_address", "start_pc", "load_address", "load_addr", "origin", "begin")


def _named(node, labels, space=None):
    if isinstance(node, dict):
        row = {_key(k): v for k, v in node.items()}
        if any(_key(row.get(k)) in labels for k in _LABELS):
            yield node, space
        for k, v in node.items():
            subspace = _space(k) or space
            if _key(k) in labels:
                yield v, subspace
            elif isinstance(v, (dict, list)):
                yield from _named(v, labels, subspace)
    elif isinstance(node, list):
        for item in node:
            if _key(item) in labels:
                yield item, space
            else:
                yield from _named(item, labels, space)


def _number(value):
    if type(value) is int:
        return value
    if isinstance(value, str) and re.fullmatch(r"(?:0[xX][0-9a-fA-F]{1,8}|[0-9]{1,10})", value):
        return int(value, 16 if value.lower().startswith("0x") else 10)
    return None


def _one(row, keys, label):
    choices = {_number(row.get(key)) for key in keys} - {None}
    _require(len(choices) <= 1, "packet layout: conflicting " + label)
    return next(iter(choices), None)


def _ranges(node, space=None, pair=False):
    if isinstance(node, list):
        lo, hi = map(_number, node) if pair and len(node) == 2 else (None, None)
        if lo is not None and hi is not None and 0 <= lo < hi <= 1 << 32:
            yield space, "address", lo, hi
        else:
            for item in node:
                yield from _ranges(item, space, pair)
        return
    if not isinstance(node, dict):
        return
    row = {_key(k): v for k, v in node.items()}
    space = next((s for k in ("image", "segment", "space", "file", "kind", "type", "section")
                  if (s := _space(row.get(k)))), space)
    pc = _one(row, _START, "start address")
    off = _one(row, ("offset", "start_offset", "image_offset", "code_offset", "data_offset", "file_offset"),
               "start offset")
    end = _one(row, ("end", "hi", "stop", "limit", "end_addr", "end_address", "end_pc", "end_exclusive"),
               "end address")
    end_off = _one(row, ("end_offset", "stop_offset"), "end offset")
    size = _one(row, ("bytes", "size", "length", "size_bytes", "length_bytes", "byte_count"), "length")
    if off is not None and space is None:
        space = "CODE" if "code_offset" in row else ("DATA" if "data_offset" in row else None)
    if end_off is None and pc is None:
        end_off = end
    for units, lo, hi in (("address", pc, end), ("offset", off, end_off)):
        if lo is None or (hi is None and size is None):
            continue
        if hi is None:
            hi = lo + size
        _require(0 <= lo < hi <= 1 << 32 and (size is None or hi - lo == size), "packet layout: invalid bounds")
        yield space, units, lo, hi
    for k, v in row.items():
        if isinstance(v, (dict, list)):
            # A naked pair is meaningful only at the named reservation or
            # within an explicit interval/member-of-intervals field.
            interval = k.rsplit("_", 1)[-1] in (
                "range", "ranges", "bounds", "span", "spans", "extent", "extents", "window", "windows",
            )
            yield from _ranges(v, _space(k) or space, pair=interval or _space(k) is not None)


def _packet_receipt(component, lock, manifest, snapshots):
    _require(component == "packets", "ORDERING: wrong protected component")
    docs = (lock,) if manifest is None else (lock, manifest)
    locked = list(_named(lock, {component}))
    rows = locked + ([] if manifest is None else list(_named(manifest, {component})))
    spans = {span for row, space in rows for span in _ranges(row, space, pair=True)}
    _require(len(spans) <= 16, "packet layout: too many protected extents")
    data_bases = set()
    if any(space != "CODE" and units == "address" for space, units, _, _ in spans):
        for doc in docs:
            for row, _ in _named(doc, {"data", "data.bin"}):
                if isinstance(row, dict):
                    data_bases.update(_number(v) for k, v in row.items() if _key(k) in _START)
            data_bases.update(_number(v) for k, v in doc.items()
                              if _key(k) in ("data_base", "data_load_addr", "data_load_address", "data_vaddr"))
    data_bases.discard(None)
    # Ambiguous/missing DATA address mapping is not grounds to assume a base.
    data_base = next(iter(data_bases)) if len(data_bases) == 1 else None
    _require(data_base is None or 0 <= data_base < 1 << 32, "packet layout: invalid DATA base")
    details = []
    for space, units, lo, hi in sorted(spans, key=lambda row: (row[0] or "", *row[1:])):
        fields = {}
        for image, field, base in (("CODE", "code", p.BASE), ("DATA", "raw_data", data_base),
                                   ("DATA", "runtime_data", data_base)):
            if space is not None and image != space:
                continue
            if (units == "offset" and space is None) or (units == "address" and base is None):
                fields[field] = "unmapped"
                continue
            start, end = (lo, hi) if units == "offset" else (lo - base, hi - base)
            copies = [getattr(snapshots[side], field) for side in SIDES]
            a = max(0, start)
            ends = [max(a, min(end, len(raw))) for raw in copies]
            _require(ends[1] == ends[2], f"packets: W28 {field} extent change intersects protected bytes")
            _require(ends[0] == ends[1], f"packets: inherited {field} capture extent differs from selected")
            b = ends[0]
            if a == b:
                fields[field] = "outside capture"
                continue
            selected, parent, child = (raw[a:b] for raw in copies)
            _require(parent == child, f"packets: W28 {field} delta intersects protected bytes")
            _require(selected == parent, f"packets: inherited {field} differs from selected")
            fields[field] = {"offset": a, "bytes_equal": b - a, "whole_extent_in_capture": (a, b) == (start, end)}
        details.append({"image": space, "coordinates": units, "start": lo, "end_exclusive": hi, "views": fields})
    overlap = {field: (False if details and all(row["views"].get(field) != "unmapped" for row in details)
                       else None) for field in ("code", "raw_data", "runtime_data")}
    return {"component": component, "named_in_source_lock": bool(locked), "extents": details,
            "w28_delta_overlap": overlap,
            "qualification": ("mapped intersections unchanged" if all(x is False for x in overlap.values()) else
                              "incomplete layout or view mapping; no overlap conclusion for unlocated bytes")}


def check():
    """Qualify the s1 paths; return public identifiers/counts, never capture bytes."""
    dirs, root, pairs, order, production, lock = _receipts()
    snapshots, paths = _snapshots()
    ids = _identities(pairs, order, production)
    images = {side: _verify_snapshot(side, snapshots[side], ids[side]) for side in SIDES}
    ordering = _verify_ordering(snapshots, order)
    parent, child = snapshots["parent"].code, snapshots["child"].code
    inherited = _verify_inherited(pairs, parent, child)
    build = pairs["W28"]["build"]
    sections, elf_verified = _verify_setup(build, snapshots)
    counts = _changes(parent, child, sections)
    stationary = sum(counts[name] for name in STATIONARY)
    total = sum(counts.values())
    _require(total == build["different_code_bytes"] == 998 and stationary == 24,
             "W28: measured delta counts disagree with receipt")
    firmware = root / "firmware"
    manifest = _manifest(dirs, firmware, paths)
    packets = _packet_receipt(order["protected_reserved_component"], lock, manifest, snapshots)
    result = {
        "status": "offline snapshot verification", "physical": False, "production_selected": False,
        "pair_sha256": PAIR_SHA, "source_lock_sha256": LOCK_SHA,
        "firmware_manifest": {"sha256": MANIFEST_SHA, "file_verified": manifest is not None},
        "images": images, "rx_ordering": ordering, "inherited_sections": inherited,
        "elf_sections_byte_verified": elf_verified,
        "setup_sections": {name: {**row, "changed_bytes": counts[name]} for name, row in sections.items()},
        "different_code_bytes": total, "stationary_changed": stationary, "emitted_changed": total - stationary,
        "packets": packets, "source_fragments": _fragments(pairs, dirs, firmware),
    }
    _require(len(json.dumps(result).encode("utf-8")) < 12 * 1024, "oversized qualification report")
    return result
