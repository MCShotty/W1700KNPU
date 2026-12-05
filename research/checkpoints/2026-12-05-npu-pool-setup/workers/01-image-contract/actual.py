"""Read-only qualification of the canonical W28 ELF and parent/child CODE pair."""

import hashlib
import json
import os
from pathlib import Path

import contract


_INPUT_ENV = ("W28_ELF", "W28_PARENT_CODE", "W28_CHILD_CODE")
_SHA256 = {
    "elf": "5781421c185e635a5f2b8e0776a332513d2c9d5d6a938e8cf025898390195bd2",
    "parent_code": contract.W27_SHA256,
    "code": "7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c",
}
_SECTION_BYTES = {
    ".setup_leaf": 66, ".setup_builder": 212, ".setup_routes": 952, ".setup_text": 82,
}
_STATIONARY_FUNCTIONS = {"w28_standalone": ".setup_leaf", "w28_builder": ".setup_builder"}
_FUNCTION_SECTIONS = {
    **_STATIONARY_FUNCTIONS,
    **{name.decode("ascii"): ".setup_routes" for _, name, _ in contract.SITES},
    **{f"w28_{name}": ".setup_text" for name in ("descriptors", "pointer", "clear_small", "finish")},
}


def _read_inputs():
    return tuple(contract._read_local(os.environ[name]) for name in _INPUT_ENV)


def _elf_extents(elf, code_bytes):
    # Use the contract's ELF representation after validate has checked the overlay.
    sections, groups = contract._sections(elf, contract.BASE + code_bytes)
    shstrndx = contract._EH.unpack_from(elf)[-1]
    section_names = contract._strings(elf, sections, shstrndx)
    section_rows, owners = {}, {}
    for group in groups:
        for lo, hi, index in group:
            section = sections[index]
            name = section_names[section.name:].partition(b"\0")[0].decode("ascii")
            contract._need(name in _SECTION_BYTES and name not in section_rows,
                           f"unexpected or duplicate W28 section {name!r}")
            payload = elf[section.offset:section.offset + section.size]
            section_rows[name] = {"pc": lo, "bytes": hi - lo,
                                  "sha256": hashlib.sha256(payload).hexdigest()}
            owners[index] = name
    contract._need({name: row["bytes"] for name, row in section_rows.items()} == _SECTION_BYTES,
                   "incorrect W28 ELF section sizes")

    table = next(section for section in sections if section.kind == 2)  # Validated SHT_SYMTAB.
    strings = contract._strings(elf, sections, table.link)
    wanted = {name.encode("ascii"): name for name in _FUNCTION_SECTIONS}
    symbols = {}
    for off, pc, size, info, _, owner in contract._SYM.iter_unpack(
            memoryview(elf)[table.offset:table.offset + table.size]):
        name = wanted.get(strings[off:].partition(b"\0")[0])
        if name is None:
            continue
        contract._need(name not in symbols and (info & 15) in (0, 2) and
                       owners.get(owner) == _FUNCTION_SECTIONS[name],
                       f"duplicate or misplaced W28 function symbol {name}")
        section = sections[owner]
        contract._need(size > 0 and section.va <= pc and pc + size <= section.va + section.size,
                       f"invalid W28 function extent for {name}")
        symbols[name] = {"pc": pc, "bytes": size}
    contract._need(symbols.keys() == _FUNCTION_SECTIONS.keys(), "missing W28 function symbols")
    for name, owner in _STATIONARY_FUNCTIONS.items():
        section = section_rows[owner]
        contract._need(symbols[name] == {"pc": section["pc"], "bytes": section["bytes"]},
                       f"{name} must cover the full stationary section {owner}")
    return section_rows, symbols


def check():
    """Return a JSON-ready report from the supplied W28 files; execute no firmware."""
    elf, parent, child = _read_inputs()
    here = Path(os.environ["W28_HERE"])
    build = json.loads(contract._read_local(here / "PAIR.json"))["build"]
    linked = json.loads(contract._read_local(here / "LINKED.json"))
    hashes = {name: hashlib.sha256(data).hexdigest()
              for name, data in (("elf", elf), ("parent_code", parent), ("code", child))}
    for name, expected in _SHA256.items():
        contract._need(hashes[name] == expected == build[name], f"unexpected W28 {name} digest")
    contract._need(linked["elf"] == hashes["elf"], "LINKED receipt identifies another ELF")

    report = contract.validate(elf, parent, child)
    for key, expected in (("elf_payload_bytes", sum(_SECTION_BYTES.values())),
                          ("different_code_bytes", 998),
                          ("different_stationary_bytes", 24),
                          ("different_island_bytes", 974)):
        contract._need(report[key] == expected, f"{key}: expected {expected}, got {report[key]}")
    contract._need(build["different_code_bytes"] == report["different_code_bytes"],
                   "PAIR receipt differs from measured CODE change count")

    sections, symbols = _elf_extents(elf, len(child))
    contract._need(sections == build["sections"], "ELF section extents or hashes differ from PAIR")
    # LINKED's analyzed_bytes is a reachability metric, not ELF st_size.
    linked_extents = {name: {"pc": row["pc"], "bytes": row["elf_bytes"]}
                      for name, row in linked["symbols"].items()}
    contract._need(symbols == build["symbols"] == linked_extents,
                   "ELF function extents differ from the PAIR/LINKED receipts")
    return {**report, "sections": sections, "symbols": symbols, "sha256": hashes}


if __name__ == "__main__":
    print(json.dumps(check(), indent=2))
