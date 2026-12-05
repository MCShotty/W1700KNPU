"""Read-only bridge from the W25 receipt to the static CODE/ELF verifier."""

from hashlib import sha256
import json
import os
from pathlib import Path

import w25_contract as w


# Whole-file pins from s10:6-12 (also s6:19 for the W24 parent).
_FILES = {
    "parent_code": ("W25_PARENT_CODE", "493f96396713f8d23fd77ad17dc2e40a56a23624f64b88642cc1c4ea784123ab"),
    "child_code": ("W25_CHILD_CODE", "f1ea9aed72bee4f767030946a6c186f931f7e63993d513aff55117c226d150a1"),
    "elf": ("W25_ELF", "5e5a29da68bc5955e0d8c1d07fdde01d994bd4ac50030935f2d587ad537bdaa0"),
}
# Allocated section names, PCs, sizes and hashes from s10:36-51.
_SECTIONS = (
    (".return_hook", 0x84004BAA, 4, "bb19ddbc71c1b1bf00aff19962cea720678459b3190281d82a42526827c3d69a"),
    (".return_select", 0x84058C00, 24, "4163d21ce65c54b21e69eb1845901c0c709c4809e05975cd56088c84b43f7422"),
    (".return_text", 0x84058C18, 78, "661edaeb9343b72a0adb3eaeb235cd1b298b79ceca22681e8bbcbac000e424ce"),
)


def _read_pinned(key):
    var, digest = _FILES[key]
    filename = os.environ.get(var)
    if not filename:
        raise w.ContractError(f"{var}: set the path to the offline input file")
    path = Path(filename)
    try:
        if not path.is_file():
            raise w.ContractError(f"{var}: expected a regular file")
        blob = path.read_bytes()
    except OSError as exc:
        raise w.ContractError(f"{var}: cannot read input file") from exc
    if sha256(blob).hexdigest() != digest:
        raise w.ContractError(f"{var}: SHA-256 pin mismatch")
    # The receipt pins the whole files by hash, not by a separate length field.
    return blob, w.Pin(len(blob), digest)


def _code_base(parent, child):
    if len(parent) != len(child):
        raise w.ContractError("W24 and W25 CODE lengths differ")
    # In the pinned pair the first permitted edit starts at PATCH, and its
    # first octet necessarily differs: LHU (0x83 here) -> JAL x0 (0x6f).
    # Use this to propose the CODE mapping, then verify every anchored range.
    off = next((i for i, (a, b) in enumerate(zip(parent, child)) if a != b), None)
    if off is None:
        raise w.ContractError("pinned CODE pair has no hook delta")
    return w.PATCH - off


def actual_inputs() -> dict:
    """Verify the three host-provided files and return a JSON-ready receipt."""
    parent, parent_pin = _read_pinned("parent_code")
    child, child_pin = _read_pinned("child_code")
    elf, elf_pin = _read_pinned("elf")
    base = _code_base(parent, child)
    hook, select, text = _SECTIONS
    spec = w.Spec(
        code_base=base, parent_pin=parent_pin, child_pin=child_pin, elf_pin=elf_pin,
        elf_entry=hook[1], dispatch=w.Extent(*select[1:3]), body=w.Extent(*text[1:3]),
        body_symbol="w25_put_owned",
    )
    proof = w.verify(parent, child, elf, spec)

    # The generic verifier also allows combined sections and other linked
    # call forms. Require the recorded split W25 layout and its actual JAL.
    if proof["sections"] != [{"name": n, "pc": pc, "bytes": size} for n, pc, size, _ in _SECTIONS]:
        raise w.ContractError("unexpected W25 section names or extents")
    for name, pc, size, digest in _SECTIONS:
        off = pc - base
        # verify() already established byte equality with the RX ELF section.
        if sha256(child[off:off + size]).hexdigest() != digest:
            raise w.ContractError(f"{name}: section SHA-256 pin mismatch")
    normal = proof["a0_zero"]
    if (normal["call_form"], normal["call_pc"], normal["link"]) != ("jal", select[1] + 8, select[1] + 12):
        raise w.ContractError("unexpected W25 linked C call layout")

    overlay_size = sum(size for _, _, size, _ in _SECTIONS)
    proof["coverage"] = {
        "elf_bytes": elf_pin.size,
        "overlay_bytes": overlay_size,
        "unchanged_outside_overlay": len(parent) - overlay_size,
    }
    proof["limits"] = [
        "Static byte and link checks only; neither selector arm was executed.",
        "No C behavior, DATA or loader validation, or device claims.",
    ]
    return proof


if __name__ == "__main__":
    print(json.dumps(actual_inputs(), sort_keys=True, separators=(",", ":")))
