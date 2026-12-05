#!/usr/bin/env python3
"""Account for the reviewed W25 CODE pair and independent original ELF offline."""

import hashlib
import json
import os
from pathlib import Path
import sys

import w25_layout as layout


# s14 in full. Pair binds the exact bytes of the W25 PAIR.json in s10.
_REVIEWED_REFERENCE = {
    "address": 2214611862,
    "bytes": 128,
    "candidate": "70df5a85b56eb376d26bdf64929f46c64217e0f803fb0c118ea663a1edb1be71",
    "changed_instruction": 2214611882,
    "elf": "24e40998d35e9db09b5679dbfd74d6c1d93c628b4f7d0abb8f414f914ed761ea",
    "linker": "ad403475d245a83b235d9be5c3c4d380372466d1ed4904792f928fb0bfddf28d",
    "original": "dde64ba2e73220c03622647b179a470b184004348a10c43fbee3690c97d664db",
    "pair": "489d2a2dc81a4ba9b5540b029065e9f574048cacafb78834e49ee2148afb854d",
    "physical": False,
    "retained_bytes": 124,
    "source": "7112a0a55227adf098e34a94e7d29a917eef46d2ecc22572afcd031207d829e4",
}
# s6:20-24, s10:36-57, s15, s17. Sizes are not inferred from neighboring symbols.
_BODY = 0x84058C18
_SECTIONS = (
    ("entry", ".return_hook", layout.HOOK, 4),
    ("selector", ".return_select", layout.WINDOW, 24),
    ("c", ".return_text", _BODY, 78),
)
_SOURCES = ("return.S", "return.c", "return.ld")
_FILE_ENV = {
    "parent_code": "W25_PARENT_CODE", "child_code": "W25_CHILD_CODE",
    "elf": "W25_ELF", "reference_elf": "W25_REFERENCE_ELF",
}


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def manifest_bytes(data):
    """Deterministic UTF-8 JSON encoding used to seal the reviewed layout."""
    return (json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


def _receipt(blob, name):
    try:
        return json.loads(blob.decode("utf-8"), object_pairs_hook=layout._json_pairs,
                          parse_constant=layout._bad_constant)
    except (ValueError, RecursionError) as exc:
        raise layout.LayoutError(f"invalid {name}: {exc}") from exc


def reviewed_manifest(pair_bytes, reference_receipt, parent_code, elf, reference_elf):
    """Translate the reviewed receipts; discover header names only in pinned ELFs."""
    review = _REVIEWED_REFERENCE
    layout._hash(pair_bytes, review["pair"], "W25 PAIR.json")
    pair = _receipt(pair_bytes, "PAIR.json")
    ref = _receipt(reference_receipt, "REFERENCE.json")
    layout._need(isinstance(ref, dict) and ref.keys() == review.keys()
                 and all(type(ref[k]) is type(v) and ref[k] == v for k, v in review.items()),
                 "unreviewed REFERENCE.json")
    build = pair["build"]
    layout._need(build["parent_code"] == layout.W24_CODE_SHA256
                 and build["code"] == pair["loader"]["rows"]["candidate"]["copied"], "wrong reviewed CODE lineage")
    layout._need((build["public"], build["acquire_link"], build["native_epilogue"]) ==
                 (layout.PUBLIC, layout.HOOK, layout.EPILOGUE) and
                 (ref["address"], ref["changed_instruction"], ref["bytes"], ref["retained_bytes"]) ==
                 (layout.PUBLIC, layout.HOOK, 128, 124), "wrong reviewed public frame")
    layout._need(set(build["source"]) == set(_SOURCES), "wrong W25 source set")
    layout._need(set(build["sections"]) == {name for _, name, _, _ in _SECTIONS}, "wrong W25 receipt sections")
    sections = {}
    for role, name, pc, size in _SECTIONS:
        row = build["sections"][name]
        layout._keys(row, "pc bytes sha256", "reviewed implementation section")
        layout._need((row["pc"], row["bytes"]) == (pc, size), f"wrong reviewed range: {name}")
        sections[role] = dict(name=name, **row)

    files = dict(parent_code=build["parent_code"], child_code=build["code"],
                 elf=build["elf"], reference_elf=ref["elf"])
    for name, data in (("parent_code", parent_code), ("elf", elf), ("reference_elf", reference_elf)):
        layout._hash(data, files[name], name)
    implementation = layout.Elf32(elf)
    original = layout.Elf32(reference_elf)
    matching = [name for name, sec in original.sections.items()
                if (sec.typ, sec.flags, sec.addr, sec.size) == (1, 6, ref["address"], ref["bytes"])]
    layout._need(len(matching) == 1, "expected one exact reference ELF payload")
    ref_name = matching[0]
    ref_data = original.contents(original.sections[ref_name])
    layout._hash(ref_data, ref["original"], "assembled original section")
    # The catalogue imports BASE indirectly. Recover the mapping from a unique,
    # independently assembled anchor in the *pinned* raw parent, then check all
    # linked offsets and unchanged spans in layout.verify, not just the anchor.
    offset = parent_code.find(ref_data)
    layout._need(offset >= 0 and parent_code.find(ref_data, offset + 1) == -1,
                 "assembled original has no unique match in parent CODE")
    base = layout._pc(ref["address"] - offset)
    payload_names = {row["name"] for row in sections.values()}
    return dict(
        schema=2, raw_base=base, elf_entry=layout.HOOK, files=files,
        sources=build["source"], sections=sections,
        metadata=sorted(implementation.sections.keys() - payload_names), c_symbol="w25_put_owned",
        public=dict(name="native_put_id", pc=ref["address"], bytes=ref["bytes"], sha256=ref["original"]),
        reference=dict(section=ref_name, elf_entry=original.entry,
                       metadata=sorted(original.sections.keys() - {ref_name}), child_sha256=ref["candidate"]),
        references=[],
        aliases={"w25_original_next": layout.HOOK + 4, "w25_original_epilogue": layout.EPILOGUE},
        calls=[dict(pc=layout.HOOK - 4, target=layout.NATIVE["native_acquire"], kind="jal"),
               dict(pc=layout.WINDOW + 8, target=_BODY, kind="jal")],
    )


def _verify(manifest, files, sources):
    blob = manifest_bytes(manifest)
    return layout.verify(blob, _sha(blob), sources=sources, **files)


def _flipped(blob, offset):
    layout._need(0 <= offset < len(blob), "negative-control offset outside input")
    return blob[:offset] + bytes([blob[offset] ^ 1]) + blob[offset + 1:]


def _negative_controls(manifest, files, sources):
    """Exercise refusals on copies; redigest decoys to test beyond the file pins."""
    rejected = []

    def refuse(name, reason, *, m=manifest, f=files, s=sources):
        try:
            _verify(m, f, s)
        except layout.LayoutError as exc:
            layout._need(reason in str(exc), f"negative control {name} failed for wrong reason: {exc}")
            rejected.append(name)
        else:
            raise layout.LayoutError(f"negative control accepted: {name}")

    def redigested(name, reason, key, changed):
        refuse(name, reason, m=dict(manifest, files=dict(manifest["files"], **{key: _sha(changed)})),
               f=dict(files, **{key: changed}))

    base = manifest["raw_base"]
    child = files["child_code"]
    changed_frame = _flipped(child, layout.PUBLIC - base)
    refuse("child-file-pin", "SHA-256 mismatch: child_code", f=dict(files, child_code=changed_frame))
    redigested("retained-original-delta", "stationary reference mismatch: native_put_id",
               "child_code", changed_frame)
    redigested("c-elf-raw-mismatch", "ELF/raw mismatch: .return_text", "child_code",
               _flipped(child, _BODY - base))
    redigested("outside-section-delta", "raw CODE change outside W25 sections", "child_code",
               _flipped(child, _BODY + manifest["sections"]["c"]["bytes"] - base))
    ref_blob = files["reference_elf"]
    ref_sec = layout.Elf32(ref_blob).sections[manifest["reference"]["section"]]
    redigested("reference-elf-parent-mismatch", "reference ELF/parent CODE mismatch", "reference_elf",
               _flipped(ref_blob, ref_sec.offset))
    overlap = dict(manifest["sections"]["c"], pc=_BODY - 2)
    refuse("overlapping-extents", "overlap: W25 section VMAs",
           m=dict(manifest, sections=dict(manifest["sections"], c=overlap)))
    refuse("wrong-continuation-alias", "wrong continuation alias: w25_original_epilogue",
           m=dict(manifest, aliases=dict(manifest["aliases"], w25_original_epilogue=layout.EPILOGUE + 2)))
    refuse("source-hash", "SHA-256 mismatch: source return.c", s=dict(sources, **{"return.c": sources["return.c"] + b"\n"}))
    return rejected


def _env_path(key):
    value = os.environ.get(key)
    layout._need(bool(value), f"missing local input path: {key}")
    return Path(value)


def actual_inputs():
    """Read the host's local snapshots and return verified accounting, not raw bytes."""
    here = _env_path("W25_HERE")
    files = {name: layout._read_regular(_env_path(env)) for name, env in _FILE_ENV.items()}
    manifest = reviewed_manifest(layout._read_regular(here / "PAIR.json"),
                                 layout._read_regular(here / "REFERENCE.json"),
                                 files["parent_code"], files["elf"], files["reference_elf"])
    directory = _env_path("W25_ROOT") / "firmware" / "npu" / "id-return"
    sources = {}
    for name in _SOURCES:
        path = directory / name
        layout._need(not path.is_symlink(), f"source is a symlink: {name}")
        sources[name] = layout._read_regular(path)
    report = _verify(manifest, files, sources)
    reference, totals = report["reference_elf"], report["totals"]
    layout._need((totals["changed_entry_bytes"], totals["selector_glue_bytes"], totals["new_executable_c_bytes"],
                  totals["w25_footprint_bytes"], report["sections"]["entry"]["different_bytes"],
                  reference["bytes"], reference["retained_bytes"], reference["net_bytes"]) ==
                 (4, 24, 78, 106, 4, 128, 124, 124), "reviewed W25 totals do not reconcile")
    totals.update(original_assembled_bytes=reference["bytes"], retained_original_bytes=reference["retained_bytes"],
                  w25_plus_retained_original_bytes=totals["w25_footprint_bytes"] + reference["net_bytes"])
    return dict(manifest_sha256=report["manifest_sha256"], pair_sha256=_REVIEWED_REFERENCE["pair"],
                files=report["files"], sources=report["sources"], raw_base=report["raw"]["pc"],
                sections=report["sections"], reference=reference, totals=totals,
                aliases=report["aliases"], calls=report["calls"],
                negative_controls=_negative_controls(manifest, files, sources), physical=False,
                scope="Static ELF, source pins and CODE only; no firmware execution or rebuild.")


if __name__ == "__main__":
    try:
        print(json.dumps(actual_inputs(), sort_keys=True, indent=2))
    except (layout.LayoutError, OSError) as exc:
        sys.exit(f"actual_layout: {exc}")
