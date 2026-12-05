"""Role 02, s1–s6: verify the assigned W30 artifacts without executing them.

The stationary change mask covers exactly five words. The two separately
linked island sections are the only other allowed CODE changes. Ghidra's
reported entry extents are not allocation sizes or measurements of execution.
"""

import hashlib
import json

from stationary import (
    VerificationError, _Elf, _EXTENTS, _ROM_BASE, _input_path, _require, _slice,
)


_PARENT_SHA = "b1db7bdaff2a5ebbee1f2fde60571fc1030878cd58df1eb3d50c1025be177713"
_ISLAND_PC, _ISLAND_END = 0x8405C800, 0x8405D000
_ISLAND_SECTIONS = ((b".sc_routes", _ISLAND_PC, 216), (b".sc_text", _ISLAND_PC + 216, 28))
_SITES = {
    "band0": (("band", 0x8400DCC2, "band_line"),),
    "force": (("store", 0x8400DAD4, "flag_store"),
              ("first", 0x8400DAE0, "flag_read"),
              ("second", 0x8400DB0A, "flag_read"),
              ("third", 0x8400DB0E, "flag_read")),
}
_ANALYZED = {"band0": 6, "force": 10}  # Scoped Ghidra report, not a trace.
_ELFS = {"stock": "W30_STOCK_ELF", "reference": "W30_REFERENCE_ELF", "candidate": "W30_ELF"}
_CODES = {name: f"W30_{name.upper()}_CODE" for name in ("parent", "shipping", "child")}


def _sha(blob):
    return hashlib.sha256(blob).hexdigest()


def _read(path, label):
    try:
        return path.read_bytes()
    except OSError:
        raise VerificationError(f"cannot read assigned input {label}") from None


def _unique_object(pairs):
    obj = dict(pairs)
    _require(len(obj) == len(pairs), "duplicate key in report JSON")
    return obj


def _report(root, name):
    raw = _read(root / name, name)
    try:
        obj = json.loads(raw, object_pairs_hook=_unique_object)
    except (UnicodeError, json.JSONDecodeError):
        raise VerificationError(f"invalid JSON in {name}") from None
    _require(isinstance(obj, dict) and obj.get("physical") is False,
             f"{name}: expected offline report")
    return obj, _sha(raw)


def _fields(row, expected, message, *, allow_extra=False):
    _require(isinstance(row, dict) and (allow_extra or row.keys() == expected.keys())
             and all(type(row.get(k)) is type(v) and row[k] == v for k, v in expected.items()),
             message)


def _flat(code, pc, size):
    return _slice(code, pc - _ROM_BASE, size, "flat CODE extent")


def _site_windows(build, child):
    sites = [site for group in _SITES.values() for site in group]
    reported = build["replacement_sites"]
    _require(isinstance(reported, dict) and reported.keys() == {name for name, _, _ in sites},
             "PAIR: wrong replacement site names")
    for name, pc, leaf in sites:
        _fields(reported[name], {"pc": pc, "resume": pc + 4, "leaf": leaf},
                f"PAIR: wrong replacement site for {name}")
        word = int.from_bytes(_flat(child, pc, 4), "little")
        _require(word & 0xFFF == 0x06F, f"{name}: replacement is not JAL x0")
        disp = ((word >> 31) << 20) | (word & 0xFF000) | ((word >> 9) & 0x800) | ((word >> 20) & 0x7FE)
        if disp & 0x100000:
            disp -= 0x200000
        target = pc + disp
        route = build["symbols"][f"w30_{name}_route"]
        _require(type(route["pc"]) is int and route["pc"] == target
                 and _ISLAND_PC <= target < _ISLAND_PC + _ISLAND_SECTIONS[0][2],
                 f"{name}: replacement misses the recorded route entry")
    return [(pc, 4) for _, pc, _ in sites]


def _unchanged_elsewhere(parent, child, windows):
    _require(len(parent) == len(child), "parent and child CODE lengths differ")
    end = 0
    for pc, size in sorted(windows):
        start = pc - _ROM_BASE
        _require(end <= start and 0 < size <= len(parent) - start, "invalid CODE change windows")
        _require(parent[end:start] == child[end:start], "unexpected CODE change outside allowed windows")
        end = start + size
    _require(parent[end:] == child[end:], "unexpected CODE change after the last allowed window")


def _verify(pair, pair_sha, source, linked, elf_files, code_files):
    build = pair["build"]
    elf_sha = {name: _sha(blob) for name, blob in elf_files.items()}
    code_sha = {name: _sha(blob) for name, blob in code_files.items()}
    _require(source["pair"] == linked["pair"] == pair_sha, "SOURCE/LINKED do not bind to PAIR.json")
    # PAIR pins the canonical stock rebuild; the role 02 assembly has its own pin.
    _require(elf_sha["stock"] == source["reference_elf"] == build["reference_elf"],
             "W30_STOCK_ELF SHA-256 mismatch")
    _require(elf_sha["reference"] == source["independent_elf"], "W30_REFERENCE_ELF SHA-256 mismatch")
    _require(elf_sha["candidate"] == source["candidate_elf"] == build["elf"] == linked["elf"],
             "W30_ELF SHA-256 mismatch")
    _require(elf_sha["stock"] != elf_sha["reference"], "expected distinct original-form ELFs")
    _require(code_sha["parent"] == build["parent_code"] == _PARENT_SHA, "W29 parent CODE SHA-256 mismatch")
    _require(code_sha["child"] == build["code"], "W30 child CODE SHA-256 mismatch")
    _require(len(set(code_sha.values())) == 3, "expected distinct W29, shipping, and W30 CODE inputs")

    parent, shipping, child = (code_files[name] for name in ("parent", "shipping", "child"))
    stock, reference, candidate = (_Elf(elf_files[name]) for name in ("stock", "reference", "candidate"))
    windows = _site_windows(build, child)
    sections = build["sections"]
    _require(isinstance(sections, dict) and sections.keys() == {
        name.decode("ascii") for name, *_ in (*_EXTENTS, *_ISLAND_SECTIONS)
    }, "PAIR: unexpected section set")
    setters = source["setters"]
    _require(isinstance(setters, dict) and setters.keys() == _SITES.keys(), "SOURCE: unexpected setter set")
    bodies = {}
    for section, symbol, pc, size in _EXTENTS:
        label, sym = section.decode("ascii"), symbol.decode("ascii")
        name = label[4:]  # .sc_
        original = _flat(parent, pc, size)
        _require(_flat(shipping, pc, size) == original, f"{name}: shipping native bytes differ from W29")
        for origin, elf in (("stock", stock), ("reference", reference)):
            _require(elf.native_bytes(section, symbol, pc, size) == original,
                     f"{name}: {origin} ELF native bytes differ from W29")
        revised = _flat(child, pc, size)
        _require(candidate.native_bytes(section, symbol, pc, size) == revised,
                 f"{name}: candidate ELF native bytes differ from child CODE")
        mask = {pc + i for i, (a, b) in enumerate(zip(original, revised)) if a != b}
        expected_mask = {site_pc + i for _, site_pc, _ in _SITES[name] for i in range(4)}
        _require(mask == expected_mask, f"{name}: wrong stationary byte change mask")
        old_sha, new_sha = _sha(original), _sha(revised)
        _fields(setters[name], {"pc": pc, "bytes": len(original), "original": old_sha,
                                "candidate": new_sha, "replacement_bytes": len(expected_mask),
                                "different_bytes": len(mask)}, f"SOURCE: wrong {name} receipt")
        _fields(sections[label], {"pc": pc, "bytes": len(revised), "sha256": new_sha},
                f"PAIR: wrong {label} section receipt")
        _fields(build["symbols"][sym], {"pc": pc, "bytes": len(revised)}, f"PAIR: wrong {sym} symbol")
        ghidra = linked["symbols"][sym]
        _fields(ghidra, {"pc": pc, "elf_bytes": len(revised), "analyzed_bytes": _ANALYZED[name]},
                f"LINKED: wrong {sym} ELF or Ghidra extent", allow_extra=True)
        bodies[name] = {"elf_bytes": len(revised), "ghidra_analyzed_bytes": ghidra["analyzed_bytes"],
                        "original_sha256": old_sha, "candidate_sha256": new_sha,
                        "changed_bytes": len(mask)}
    _require(build["original"] == {n: b["original_sha256"] for n, b in bodies.items()},
             "PAIR: wrong original-body digests")

    _require(not any(_flat(parent, _ISLAND_PC, _ISLAND_END - _ISLAND_PC)),
             "the parent island is not wholly zero")
    island = {}
    for section, pc, size in _ISLAND_SECTIONS:
        label = section.decode("ascii")
        data = candidate.executable_bytes(section, pc, size)
        revised = _flat(child, pc, size)
        _require(data == revised, f"{label}: candidate ELF bytes differ from child CODE")
        digest = _sha(data)
        _fields(sections[label], {"pc": pc, "bytes": len(data), "sha256": digest},
                f"PAIR: wrong {label} section receipt")
        island[label] = {"elf_bytes": len(data), "sha256": digest,
                         "changed_bytes": sum(byte != 0 for byte in revised)}
        windows.append((pc, size))
    _unchanged_elsewhere(parent, child, windows)
    stationary_changes = sum(b["changed_bytes"] for b in bodies.values())
    code_changes = stationary_changes + sum(s["changed_bytes"] for s in island.values())
    _fields(build, {"different_code_bytes": code_changes}, "PAIR: wrong CODE difference count", allow_extra=True)
    _require(code_changes == 225, "wrong total number of W30 CODE differences")
    return {
        "pair_sha256": pair_sha, "elf_sha256": elf_sha, "code_sha256": code_sha,
        "native_bytes": sum(body["elf_bytes"] for body in bodies.values()),
        "stationary_changed_bytes": stationary_changes, "code_changed_bytes": code_changes,
        "setters": bodies, "island_sections": island,
    }


def check():
    """Require the assigned read-only inputs; return only digests, sizes and counts."""
    root = _input_path(None, "W30_HERE")
    pair, pair_sha = _report(root, "PAIR.json")
    source, _ = _report(root, "SOURCE.json")
    linked, _ = _report(root, "LINKED.json")
    elf_files = {name: _read(_input_path(None, env), env) for name, env in _ELFS.items()}
    code_files = {name: _read(_input_path(None, env), env) for name, env in _CODES.items()}
    try:
        return _verify(pair, pair_sha, source, linked, elf_files, code_files)
    except (KeyError, TypeError):
        raise VerificationError("missing or malformed scoped report field") from None


if __name__ == "__main__":
    try:
        print(json.dumps(check(), sort_keys=True))
    except VerificationError as exc:
        raise SystemExit(f"actual: {exc}") from None
