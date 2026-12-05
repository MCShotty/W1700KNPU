"""Read-only byte qualification of W29's six stationary public wrappers."""

import hashlib
import json
import os
import struct
from dataclasses import dataclass
from pathlib import Path


BASE = 0x84000000
ISLAND = (0x8405C000, 0x8405C800)
ISLAND_SECTIONS = ((".cb_routes", 0x8405C000, 132), (".cb_text", 0x8405C084, 10))
W28_CODE_SHA = "7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c"

# SOURCE.json pins from s4. The source/linker entries are provenance metadata;
# this check rehashes the mounted artifacts, not the optional build sources.
SOURCE_PINS = {
    "candidate_elf": "84f2c3450e9c8c82dc46701b6f85e564c6432251a7863a7e6c9ff66e83f68a24",
    "independent_elf": "1e07e3c0cfa9bbabcd810d327df77f3d72df0bdcbba054c5a5cf3d266b764cf1",
    "linker": "df9fca72e090ea9a58f1c8904288e191c13884f45114a005d92aed2d8871d3c9",
    "pair": "d636dac326ed37f108694b88454ed8cf5256a77feeba4c6a227d7449283b93d8",
    "reference_elf": "bda67ad17d624d0154bb9d1e54da6e316df9a3973c8aba8165e9828dd0d18304",
    "source": "430dc9eccc8647b1cd63548006c8adbe8b2fe3e2e97657f6950fd5d95bc6e1d5",
}


@dataclass(frozen=True)
class Wrapper:
    name: str
    pc: int
    size: int
    call: int
    inner: int
    route: int
    edit_offset: int = 0
    edit_size: int = 4

    @property
    def edit(self):
        start = self.pc + self.edit_offset
        return start, start + self.edit_size


# s2 public VMAs and call sites, s3 route VMAs, s6 original section layout.
WRAPPERS = (
    Wrapper("band0",   0x8400FF88, 20, 0x8400FF90, 0x8400DCC0, 0x8405C000),
    Wrapper("txcheck", 0x8400FB84, 48, 0x8400FBA6, 0x8400E30E, 0x8405C018, 0x20, 6),
    Wrapper("pkt",     0x8400FEBE, 18, 0x8400FEC4, 0x8400DBBE, 0x8405C030),
    Wrapper("txpkt",   0x8400FB2E, 18, 0x8400FB34, 0x8400E2BC, 0x8405C044),
    Wrapper("ba",      0x8400FEAC, 18, 0x8400FEB2, 0x8400DC0E, 0x8405C058),
    Wrapper("force",   0x8400FF0C, 20, 0x8400FF14, 0x8400DACE, 0x8405C06C),
)


class VerificationError(ValueError):
    pass


def _require(ok, message):
    if not ok:
        raise VerificationError(message)


def _sha(image):
    return hashlib.sha256(image).hexdigest()


def _pinned_file(env, expected_sha):
    image = Path(os.environ[env]).read_bytes()
    _require(_sha(image) == expected_sha, f"{env}: SHA-256 mismatch")
    return image


_EHDR = struct.Struct("<16sHHIIIIIHHHHHH")
_SHDR = struct.Struct("<10I")


class _ELF:
    def __init__(self, image, role):
        self.image, self.role = image, role
        self.sections = {}
        _require(len(image) >= _EHDR.size, f"{role}: short ELF header")
        (ident, kind, machine, version, _, _, shoff, _, hsize,
         _, _, entsize, nsec, stridx) = _EHDR.unpack_from(image)
        _require(ident[:7] == b"\x7fELF\x01\x01\x01" and
                 (kind, machine, version, hsize) == (2, 243, 1, _EHDR.size),
                 f"{role}: expected linked little-endian RV32 ELF")
        shend = shoff + nsec * _SHDR.size
        _require(entsize == _SHDR.size and 0 < stridx < nsec and
                 _EHDR.size <= shoff <= shend <= len(image), f"{role}: section table")
        headers = [_SHDR.unpack_from(image, shoff + j * entsize) for j in range(nsec)]
        _, strkind, _, _, stroff, strlen, *_ = headers[stridx]
        _require(strkind == 3 and _EHDR.size <= stroff < stroff + strlen <= len(image),
                 f"{role}: section-name table")
        strings = image[stroff:stroff + strlen]
        metadata = ((shoff, shend), (stroff, stroff + strlen))
        for nameoff, kind, flags, pc, off, size, *_ in headers[1:]:
            if not (size and flags & 2):  # Ignore empty and non-allocated sections.
                continue
            stop = strings.find(b"\0", nameoff)
            _require(nameoff < stop and pc + size <= 1 << 32, f"{role}: section header")
            name = strings[nameoff:stop].decode("ascii")
            _require(name not in self.sections, f"{role}: duplicate section {name}")
            if kind != 8:  # SHT_NOBITS has no file extent.
                _require(_EHDR.size <= off < off + size <= len(image) and
                         not any(off < hi and lo < off + size for lo, hi in metadata),
                         f"{role}: invalid file extent for {name}")
            self.sections[name] = (pc, size, off, kind, flags)

    def span(self, pc, size, name=None):
        """Read code at its linked VMA, not at an ELF file offset or by ordinal."""
        label = f"{self.role}: {name or 'code'} at {pc:#010x}"
        if name is not None:
            section = self.sections.get(name)
            _require(section is not None and section[:2] == (pc, size),
                     f"{label}: section missing or wrong VMA/size")
        else:
            # The canonical stock ELF is a separate on-disk witness. Locate
            # this span by VMA without assuming it uses .ref.* section names.
            hits = [s for s in self.sections.values() if s[0] < pc + size and pc < s[0] + s[1]]
            _require(len(hits) == 1, f"{label}: missing or ambiguous VMA")
            section = hits[0]
        start, length, off, kind, flags = section
        _require(kind == 1 and flags & 7 == 6 and start <= pc < pc + size <= start + length,
                 f"{label}: not within executable read-only PROGBITS")
        off += pc - start
        return self.image[off:off + size]


def _code(image, pc, size, role):
    off = pc - BASE
    _require(0 <= off < off + size <= len(image), f"{role}: short span at {pc:#010x}")
    return image[off:off + size]


def _same(expected, observed, pc, role):
    if expected != observed:
        _require(len(expected) == len(observed), f"{role}: length mismatch at {pc:#010x}")
        off = next(i for i, (old, new) in enumerate(zip(expected, observed)) if old != new)
        raise VerificationError(f"{role}: byte mismatch at {pc + off:#010x}")


def _match_original(independent, pc, *, stock, parent, shipping):
    for role, data in (("stock ELF", stock), ("parent CODE", parent), ("shipping CODE", shipping)):
        _same(independent, data, pc, role)


def _changes_only(before, after, spans, *, base):
    """Count actual edits and compare every byte outside half-open VMA spans."""
    _require(len(before) == len(after), "candidate and original differ in length")
    cursor, changed = 0, 0
    for lo, hi in sorted(spans):
        i, j = lo - base, hi - base
        _require(cursor <= i < j <= len(before), f"invalid or overlapping edit span at {lo:#010x}")
        _same(before[cursor:i], after[cursor:i], base + cursor, "candidate outside allowed spans")
        changed += sum(old != new for old, new in zip(before[i:j], after[i:j]))
        cursor = j
    _same(before[cursor:], after[cursor:], base + cursor, "candidate outside allowed spans")
    return changed


def _jal(span, start, pc, rd, target):
    off = pc - start
    _require(0 <= off and off + 4 <= len(span), f"JAL outside wrapper at {pc:#010x}")
    word = int.from_bytes(span[off:off + 4], "little")
    imm = ((word >> 31) << 20) | ((word >> 20 & 1) << 11) | ((word >> 21 & 0x3FF) << 1) | (word & 0xFF000)
    displacement = imm - (1 << 21) if imm & (1 << 20) else imm
    _require((word & 0x7F, word >> 7 & 31, (pc + displacement) & 0xFFFFFFFF) == (0x6F, rd, target),
             f"wrong JAL at {pc:#010x} (expected x{rd} to {target:#010x})")


def _candidate_span(elf, child, build, name, pc, size):
    data = elf.span(pc, size, name)
    _same(data, _code(child, pc, size, "child CODE"), pc, "candidate ELF vs child CODE")
    _require(build["sections"][name] == {"pc": pc, "bytes": size, "sha256": _sha(data)},
             f"PAIR: candidate section {name} does not describe the bytes")
    return data


def check():
    """Corroborate the mounted independent, stock, and CODE bytes; raise on disagreement."""
    here = Path(os.environ["W29_HERE"])
    source = json.loads((here / "SOURCE.json").read_bytes())
    pair_raw = (here / "PAIR.json").read_bytes()
    for key, digest in SOURCE_PINS.items():
        _require(source[key] == digest, f"SOURCE: wrong {key} pin")
    _require(_sha(pair_raw) == source["pair"], "SOURCE: PAIR file SHA-256 mismatch")
    pair = json.loads(pair_raw)
    build = pair["build"]
    _require(build["reference_elf"] == source["reference_elf"] and build["elf"] == source["candidate_elf"],
             "PAIR and SOURCE disagree on ELF roles")
    _require(build["parent_code"] == W28_CODE_SHA, "PAIR: wrong W28 build parent pin")
    # The loader table's baseline CODE is distinct from the direct build parent.
    shipping_sha = pair["loader"]["rows"]["parent"]["code"]
    _require(len({shipping_sha, build["parent_code"], build["code"]}) == 3, "CODE role pins alias")
    parent = _pinned_file("W29_PARENT_CODE", build["parent_code"])
    shipping = _pinned_file("W29_SHIPPING_CODE", shipping_sha)
    child = _pinned_file("W29_CHILD_CODE", build["code"])
    independent = _ELF(_pinned_file("W29_REFERENCE_ELF", source["independent_elf"]), "independent ELF")
    stock = _ELF(_pinned_file("W29_STOCK_ELF", source["reference_elf"]), "stock ELF")
    candidate = _ELF(_pinned_file("W29_ELF", source["candidate_elf"]), "candidate ELF")

    names = {w.name for w in WRAPPERS}
    public = {".cb_" + name for name in names}
    _require(set(independent.sections) == {".ref." + name for name in names},
             "independent ELF: expected exactly six nonempty allocated wrapper sections")
    _require(set(source["wrappers"]) == names and set(build["original"]) == public and
             set(build["sections"]) == public | {name for name, _, _ in ISLAND_SECTIONS},
             "PAIR/SOURCE: unexpected section inventory")

    wrapper_bytes = wrapper_changes = 0
    vmas = {}
    for w in WRAPPERS:
        cb = ".cb_" + w.name
        original = independent.span(w.pc, w.size, ".ref." + w.name)
        _match_original(original, w.pc, stock=stock.span(w.pc, w.size),
                        parent=_code(parent, w.pc, w.size, "parent CODE"),
                        shipping=_code(shipping, w.pc, w.size, "shipping CODE"))
        replacement = _candidate_span(candidate, child, build, cb, w.pc, w.size)
        changed = _changes_only(original, replacement, [w.edit], base=w.pc)
        orig_sha = _sha(original)
        _require(build["original"][cb] == orig_sha, f"PAIR: original {w.name} SHA-256 mismatch")
        _require(source["wrappers"][w.name] == {
            "pc": w.pc, "bytes": w.size, "original": orig_sha, "candidate": _sha(replacement),
            "different_bytes": changed, "replacement_bytes": w.edit_size,
        }, f"SOURCE: {w.name} row does not describe the compared bytes")
        _jal(original, w.pc, w.call, 1, w.inner)
        if w.name == "txcheck":
            _jal(original, w.pc, 0x8400FBA0, 1, 0x840048F4)
            _require(replacement[w.edit_offset:w.edit_offset + 2] == b"\x22\x85", "txcheck: expected c.mv a0,s0")
            _jal(replacement, w.pc, w.call, 1, w.route)
        else:
            _jal(replacement, w.pc, w.pc, 0, w.route)
        wrapper_bytes += len(original)
        wrapper_changes += changed
        vmas[w.name] = f"{w.pc:#010x}"

    _require(wrapper_bytes == 142, "wrong total public span size")
    lo, hi = ISLAND
    _require(not any(_code(parent, lo, hi - lo, "parent reservation")), "W28 island not zero")
    allowed = [w.edit for w in WRAPPERS]
    for name, pc, size in ISLAND_SECTIONS:
        _require(lo <= pc < pc + size <= hi, f"{name} outside island")
        _candidate_span(candidate, child, build, name, pc, size)
        allowed.append((pc, pc + size))
    code_changes = _changes_only(parent, child, allowed, base=BASE)
    _require(code_changes == build["different_code_bytes"], "PAIR: CODE difference count mismatch")
    return {"wrappers": vmas, "wrapper_bytes": wrapper_bytes,
            "changed_wrapper_bytes": wrapper_changes, "changed_code_bytes": code_changes}


if __name__ == "__main__":
    print(json.dumps(check(), separators=(",", ":")))
