"""Check the host's stationary reference against the pinned W24/W25 CODE pair."""

import hashlib
import json
import os
from pathlib import Path
import struct

import w25_stationary as w25

# Whole raw CODE pins: s11 build.parent_code/code, also in s12. Pair ID: s15.
_PARENT_SHA256 = "493f96396713f8d23fd77ad17dc2e40a56a23624f64b88642cc1c4ea784123ab"
_CHILD_SHA256 = "f1ea9aed72bee4f767030946a6c186f931f7e63993d513aff55117c226d150a1"
_PAIR_SHA256 = "489d2a2dc81a4ba9b5540b029065e9f574048cacafb78834e49ee2148afb854d"
_HOOK = 0x84004BAA
_SELECTOR = 0x84058C00
_LO = _HOOK - w25.ENTRY
_HI = _LO + 4
_NATIVE_LHU = bytes.fromhex("83d6c17e")  # s7 FIRST at the acquire link


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _reference_text(elf):
    # The ELF is a section container. Resolve the put range by VMA, not by
    # ELF entry point, section name, or searching for matching code bytes.
    if (len(elf) < 52 or elf[:7] != b"\x7fELF\x01\x01\x01"
            or struct.unpack_from("<HHI", elf, 16) != (2, 243, 1)):
        raise ValueError("expected linked little-endian RISC-V ELF32 reference")
    shoff, = struct.unpack_from("<I", elf, 32)
    ehsize, _, _, shent, shnum = struct.unpack_from("<5H", elf, 40)
    if (ehsize != 52 or shent != 40 or not shnum
            or not 52 <= shoff <= len(elf) - shent * shnum):
        raise ValueError("invalid reference ELF section table")
    matches = []
    for header in range(shoff, shoff + shent * shnum, shent):
        kind, flags, addr, pos, size = struct.unpack_from("<5I", elf, header + 4)
        if (kind == 1 and (flags & 6) == 6  # SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR
                and addr <= w25.ENTRY and w25.ENTRY + w25.SIZE <= addr + size):
            if pos + size > len(elf) or addr + size > 1 << 32:
                raise ValueError("invalid file-backed range in reference ELF")
            start = pos + w25.ENTRY - addr
            matches.append(elf[start:start + w25.SIZE])
    if len(matches) != 1:
        raise ValueError("need one executable reference ELF section covering the put VMA")
    return matches[0]


def _put_offset(parent, original_sha):
    """Locate the receipted W24 range independently of the assembled ELF."""
    hits = []
    at = parent.find(_NATIVE_LHU, _LO)
    while at >= 0:
        off = at - _LO
        end = off + w25.SIZE
        if end > len(parent):
            break
        if _sha(parent[off:end]) == original_sha:
            hits.append(off)
        at = parent.find(_NATIVE_LHU, at + 1)
    if len(hits) != 1:
        raise ValueError("need one W24 put window matching REFERENCE.json original SHA-256")
    return hits[0]


def _check(parent, child, elf, receipt):
    if _sha(parent) != _PARENT_SHA256:
        raise ValueError("W24 whole CODE SHA-256 mismatch")
    if _sha(child) != _CHILD_SHA256:
        raise ValueError("W25 whole CODE SHA-256 mismatch")
    if len(parent) != len(child):
        raise ValueError("W24/W25 CODE extents differ")
    if not isinstance(receipt, dict):
        raise ValueError("REFERENCE.json must be an object")
    fields = dict(address=w25.ENTRY, bytes=w25.SIZE, changed_instruction=_HOOK,
                  retained_bytes=w25.SIZE - 4, pair=_PAIR_SHA256, physical=False)
    for key, want in fields.items():
        got = receipt.get(key)
        if type(got) is not type(want) or got != want:
            raise ValueError(f"unexpected REFERENCE.json {key}")
    if _sha(elf) != receipt.get("elf"):
        raise ValueError("reference ELF SHA-256 differs from REFERENCE.json")

    # s7 uses the same flat PC-to-file mapping for both raw CODE files.
    off = _put_offset(parent, receipt.get("original"))
    original = parent[off:off + w25.SIZE]
    candidate = child[off:off + w25.SIZE]
    insns = w25.verify(original)
    w25.compare_bytes(original, _reference_text(elf))
    if candidate[:_LO] != original[:_LO] or candidate[_HI:] != original[_HI:]:
        raise ValueError("W25 changed bytes outside the word at 0x84004baa")
    # The verified original LHU and the replacement JAL are both four bytes.
    # Different opcodes prove the word differs; all other bytes match above.
    hook = int.from_bytes(candidate[_LO:_HI], "little")
    if (hook & 0x7F) != 0x6F or w25._jal(hook, _HOOK) != (0, _SELECTOR, None):
        raise ValueError("W25 hook must be a four-byte jal zero to 0x84058c00")
    if _sha(candidate) != receipt.get("candidate"):
        raise ValueError("W25 put-window candidate SHA-256 differs from REFERENCE.json")
    return dict(address=w25.ENTRY, bytes=w25.SIZE, file_offset=off, instructions=len(insns),
                retained_bytes=w25.SIZE - 4, changed_instruction=_HOOK, changed_width=4,
                changed_words=1, hook_target=_SELECTOR, hook_link=None,
                reference_elf_matches_w24=True, physical=False,
                scope="Static put window only; no guest or device execution.")


def _path(name):
    value = os.environ.get(name)
    if not value:
        raise ValueError(f"set {name} to its host-provided local path")
    return Path(value)


def actual_inputs():
    """Read the four local inputs and return a JSON-serializable check result."""
    receipt = json.loads((_path("W25_HERE") / "REFERENCE.json").read_bytes())
    return _check(_path("W25_PARENT_CODE").read_bytes(), _path("W25_CHILD_CODE").read_bytes(),
                  _path("W25_REFERENCE_ELF").read_bytes(), receipt)


if __name__ == "__main__":
    print(json.dumps(actual_inputs(), sort_keys=True))