"""Read-only, exact W23-full -> W24 public-outer offline comparison.

compare_delta checks structure and bytes, without establishing provenance.
validate_pair also binds externally supplied pins. actual_inputs binds the
specific checkpoint records and reads only explicitly supplied local artifacts.
"""

from dataclasses import dataclass, replace
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
from struct import unpack_from


BASE = 0x84000000
PUBLIC, DISPATCH, BODY, LIMIT = 0x84009DA4, 0x84058800, 0x84058814, 0x84058C00
CODE_SHA_OFFSET = 25664  # s3: raw DATA, descriptor + 64
_W23_CODE_SIZE = 2215691756 - BASE  # s3: end of the full CODE comparison
_LAYOUT = ((".outer_entry", PUBLIC, 4, "w24_public_rx"),
           (".outer_dispatch", DISPATCH, 20, "w24_dispatch"),
           (".outer_text", BODY, 490, "w24_rx_service"))
_PROLOGUE = bytes.fromhex("13172500")
_CALLERS = ((0x8400ED8E, PUBLIC), (0x8400EDD8, PUBLIC))
_BAND_EDGES = ((0x84009E74, 0x84004C16), (0x84009EB6, 0x84057400),
               (0x84009F58, 0x84057200), (0x84009F9E, 0x84057200))
_EXTERNALS = {"native_pop_id": 0x84004C16, "native_put_id": 0x84004B96,
              "native_empty_diag": 0x8400BAD6, "w23_band_forward": 0x84057400,
              "w23_band_publish": 0x84057200, "w24_native_after_first": PUBLIC + 4}
_HELPERS = {pc: name for name, pc in _EXTERNALS.items() if name != "w24_native_after_first"}
_FUNCTIONS = {symbol: (name, pc, n) for name, pc, n, symbol in _LAYOUT}

# W23 retained anchor spans/pins from s2:26-41 and s3:171-221,286-291.
_RETAINED = (
    ("core2-check-1", 2214653054, 2214653058, "98a70be79ff70d2cdd8f8e2aaa480483a0cb40d8741812d1f68c5cef71a5fcc7"),
    ("core2-check-2", 2214653122, 2214653126, "c7b2b3e04222c8219e3f34f360e06b138728c5c1df131336b9fbcd1a45e1247a"),
    ("core2-check-3", 2214653158, 2214653162, "54f6c3ed1e93ca32a2d6753f589eaefe8c7a4ff080c1034576c2ac58f516e9c8"),
    ("old-band-neighborhood", 2214654388, 2214655248, "f13f9dac7026348d9fb707d5fb1efc305556fa0c4de995a662205c22fbc68deb"),
    ("original-id-pop", 2214611990, 2214612172, "09ee685408d9d21cdadfcfe40d7c7c6555f9e79c2489004a051761ae2953773b"),
    ("runtime-pop-call", 2214633076, 2214633082, "9b334f8f384feee666f566c0ebd86cd2d5e8ddd21b827ce9f4193df2583d7a75"),
    ("selected-startup-gate", 2214650746, 2214650750, "214bd3e7d704c70796560207233ef3609494e6b7b1434580480e43436c4ab661"),
    ("w22-startup-only-pop", 2214948864, 2214949008, "c204ef9345e3593a2e0f1599274c2ca2213b23f71c4c6e3dce8e3decbce4fbf2"),
    ("w22-startup-pop-edge", 2214943794, 2214943796, "c48349b1e4a8e7d3efb30b6a45a03956ca5d59cd8ab44c221cb5085ec4a5e567"),
    ("w22-startup-pop-setup", 2214943730, 2214943734, "7ff83a7821ff403e74c2b9caa8f06de1f9a5cc454b37e0425f37608cb478af86"),
    ("band-publisher", 2214949376, 2214949424, "55fd8ef517d81ace825169f8dc2a8b3bb4189558a692bdc0fd2c0c5b6112058c"),
    ("band-forward", 2214949888, 2214950402, "731638c0390dbcb90779d3ebf1a59b2260e9e1fb07f4597f3365e32b679fb3ae"),
    ("forward-constants", 2214950404, 2214950460, "1f2b3613bbfd229818df17b36a58f4509d5e508d81a9e654d02b1e2eb0ec3793"),
)

# These pin the *records* supplying expected artifacts, not the artifacts under test.
_W23_RECORD = "ef01e25143a354b15482e8a027e7eea12a6088ab24e59046d8a221ce86b30fe2"  # s3/s5
_W24_RECORD = "a03599acd4adafbceea542b895d4e49ffb9b7b216862da926f65f731f4fc8a2f"  # s6
_MANIFEST = "52d0b81ef8709eec0b7b8990a659ae3c6e0495661ed256e3e5ea199e2daf1f54"  # s3/s6
_W23_HERE = Path("research/checkpoints/2026-12-05-npu-band-handoff")
_SOURCES = ("entry.S", "outer.c", "outer.h", "outer.ld")
ACTUAL_ENV = ("W24_ROOT", "W24_HERE", "W24_PARENT_CODE", "W24_PARENT_DATA",
              "W24_CHILD_CODE", "W24_CHILD_DATA", "W24_ELF", "W24_SOURCE_LOCK", "W24_MANIFEST")


class ValidationError(ValueError):
    """Refusal with a machine-readable check category in .check."""

    def __init__(self, check: str, detail: str):
        self.check = check
        super().__init__(f"{check}: {detail}")


def _require(ok, check, detail):
    if not ok:
        raise ValidationError(check, detail)


@dataclass(frozen=True)
class Section:
    name: str
    pc: int
    data: bytes
    flags: int = 6


@dataclass(frozen=True)
class Symbol:
    name: str
    pc: int
    size: int
    section: str  # exact section name or SHN_ABS
    kind: str  # ELF symbol type, e.g. STT_FUNC


@dataclass(frozen=True)
class Linked:
    sections: tuple[Section, ...]
    symbols: tuple[Symbol, ...]


@dataclass(frozen=True)
class Pair:
    parent_code: bytes
    parent_data: bytes
    child_code: bytes
    child_data: bytes


@dataclass(frozen=True)
class Inputs:
    pair: Pair
    elf: bytes
    manifest: bytes
    source_lock: bytes


@dataclass(frozen=True)
class Pins:
    """Expected complete-file SHA-256s and separate named-section SHA-256s."""

    parent_code: str
    parent_data: str
    child_code: str
    child_data: str
    elf: str
    manifest: str
    source_lock: str
    sections: tuple[tuple[str, str], ...]


def _layout(linked: Linked) -> dict[str, Section]:
    sections = {s.name: s for s in linked.sections}
    _require(len(linked.sections) == len(_LAYOUT) and
             set(sections) == {name for name, *_ in _LAYOUT},
             "elf.sections", "expected three separate nonempty allocated sections")
    for name, pc, n, _ in _LAYOUT:
        s = sections[name]
        _require(type(s.data) is bytes and (s.pc, len(s.data), s.flags) == (pc, n, 6),
                 "elf.sections", f"wrong extent, bytes or flags for {name}")
    symbols = {s.name: s for s in linked.symbols}
    _require(len(symbols) == len(linked.symbols) and set(symbols) == (_FUNCTIONS.keys() | _EXTERNALS.keys()),
             "elf.symbol", "required symbols missing, unexpected or duplicated")
    for name, (section, pc, n) in _FUNCTIONS.items():
        s = symbols[name]
        _require((s.section, s.pc, s.size, s.kind) == (section, pc, n, "STT_FUNC"),
                 "elf.symbol", f"wrong function extent or section for {name}")
    for name, pc in _EXTERNALS.items():
        s = symbols[name]
        _require((s.section, s.pc) == ("SHN_ABS", pc), "elf.symbol", f"wrong absolute binding for {name}")
    return sections


def read_w24_elf(blob: bytes) -> Linked:
    """Extract exact named file-backed sections and required symbols, without executing ELF."""
    _require(type(blob) is bytes, "elf.input", "immutable ELF bytes required")
    try:
        from elftools.elf.elffile import ELFFile
        from elftools.elf.sections import SymbolTableSection
    except ImportError as exc:
        raise ValidationError("elf.dependency", "pyelftools is required for ELF input") from exc
    try:
        e = ELFFile(BytesIO(blob))
        _require((e.elfclass, e.little_endian, e["e_machine"], e["e_type"], e["e_entry"]) ==
                 (32, True, "EM_RISCV", "ET_EXEC", PUBLIC), "elf.header", "not the W24 RV32 linked executable")
        sections, names, ranges, tables = [], {}, [], []
        for index, s in enumerate(e.iter_sections()):
            if s.name == ".symtab":
                tables.append(s)
            if not (s["sh_flags"] & 2) or not s["sh_size"]:
                continue  # allocation policy concerns nonempty sections, as in s4
            offset, n = s["sh_offset"], s["sh_size"]
            _require(s["sh_type"] == "SHT_PROGBITS" and s["sh_flags"] == 6 and
                     0 < offset < offset + n <= len(blob), "elf.sections", f"invalid file-backed RX section {s.name}")
            _require(all(offset + n <= a or offset >= b for a, b in ranges),
                     "elf.sections", "overlapping section file bytes")
            ranges.append((offset, offset + n))
            names[index] = s.name
            sections.append(Section(s.name, s["sh_addr"], blob[offset:offset + n], s["sh_flags"]))
        _require(len(tables) == 1 and isinstance(tables[0], SymbolTableSection) and
                 tables[0]["sh_type"] == "SHT_SYMTAB", "elf.symbol", "need one static .symtab")
        symbols = []
        for s in tables[0].iter_symbols():
            if s.name in _FUNCTIONS or s.name in _EXTERNALS:
                ndx = s["st_shndx"]
                symbols.append(Symbol(s.name, s["st_value"], s["st_size"],
                                      names.get(ndx, "other") if isinstance(ndx, int) else ndx,
                                      s["st_info"]["type"]))
    except ValidationError:
        raise
    except Exception as exc:
        # Normalize pyelftools/construct failures at this untrusted parser boundary.
        raise ValidationError("elf.parse", f"could not parse ELF ({type(exc).__name__})") from exc
    linked = Linked(tuple(sections), tuple(symbols))
    _layout(linked)
    return linked


def _signed(n, width):
    sign = 1 << (width - 1)
    return (n ^ sign) - sign


def _jal(pc, word):
    imm = (((word >> 31) & 1) << 20) | (((word >> 21) & 0x3ff) << 1)
    imm |= (((word >> 20) & 1) << 11) | (((word >> 12) & 0xff) << 12)
    return (pc + _signed(imm, 21)) & 0xffffffff, (word >> 7) & 31


def _check_jal(pc, word, target, rd, check):
    _require((word & 0x7f) == 0x6f and _jal(pc, word) == (target, rd),
             check, f"wrong JAL target or rd at {pc:#x}")


def _word(data, pos):
    return unpack_from("<I", data, pos)[0]


def _edges(pair, expected, check):
    edges = []
    for pc, target in expected:
        off = pc - BASE
        old = pair.parent_code[off:off + 4]
        _require(old == pair.child_code[off:off + 4], check, f"instruction changed at {pc:#x}")
        _check_jal(pc, _word(old, 0), target, 1, check)
        edges.append({"pc": pc, "target": target, "rd": 1, "link": pc + 4, "size": 4, "bytes": old.hex()})
    return edges


def _c_jump(pc, word):
    imm = (((word >> 12) & 1) << 11) | (((word >> 11) & 1) << 4) | (((word >> 9) & 3) << 8)
    imm |= (((word >> 8) & 1) << 10) | (((word >> 7) & 1) << 6) | (((word >> 6) & 1) << 7)
    imm |= (((word >> 3) & 7) << 1) | (((word >> 2) & 1) << 5)
    return (pc + _signed(imm, 12)) & 0xffffffff


def _helper_calls(text):
    # Walk RV32IMAC instruction boundaries, not overlapping halfwords or aligned words.
    insns, pos = [], 0
    while pos < len(text):
        lo = unpack_from("<H", text, pos)[0]  # the exact text extent is even
        size = 2 if lo & 3 != 3 else 4
        _require(lo & 0x1f != 0x1f and pos + size <= len(text),
                 "helper.instruction", f"unsupported or truncated instruction at {BODY + pos:#x}")
        insns.append((BODY + pos, size, lo if size == 2 else _word(text, pos)))
        pos += size
    boundaries = {pc for pc, _, _ in insns}
    calls = []
    for i, (pc, size, word) in enumerate(insns):
        if size == 2:
            if (word & 0xe003) in (0x2001, 0xa001):  # RV32 C.JAL or C.J
                _require(_c_jump(pc, word) in boundaries, "helper.target", f"nonlocal compressed J at {pc:#x}")
            continue
        opcode = word & 0x7f
        if opcode == 0x6f:
            _require(_jal(pc, word)[0] in boundaries, "helper.target", f"nonlocal relaxed JAL at {pc:#x}")
        if opcode != 0x17 or i + 1 == len(insns):  # AUIPC
            continue
        jump_pc, jump_size, jump = insns[i + 1]
        base = (word >> 7) & 31
        if jump_size != 4 or jump & 0x707f != 0x67 or not base or (jump >> 15) & 31 != base:
            continue  # not a paired direct JALR through this AUIPC result
        target = (pc + _signed(word & 0xfffff000, 32) + _signed(jump >> 20, 12)) & 0xfffffffe
        if target in boundaries:
            continue
        rd = (jump >> 7) & 31
        _require(target in _HELPERS and rd in (0, 1), "helper.target",
                 f"unexpected external AUIPC/JALR at {pc:#x}: target {target:#x}, rd {rd}")
        calls.append({"symbol": _HELPERS[target], "pc": pc, "jump_pc": jump_pc, "target": target,
                      "rd": rd, "link": jump_pc + 4 if rd else None, "size": 8, "encoding": "AUIPC/JALR"})
    counts = {name: sum(c["symbol"] == name for c in calls) for name in _HELPERS.values()}
    _require(counts["w23_band_forward"] >= 1 and counts["w23_band_publish"] == 2,
             "helper.count", "expected C forward edge(s) and two separate C publisher sites")
    return calls, counts


def compare_delta(pair: Pair, linked: Linked) -> dict:
    """Compare immutable CODE/full raw DATA and section bytes; does not bind artifact identity."""
    sections = _layout(linked)
    p, c, pd, cd = pair.parent_code, pair.child_code, pair.parent_data, pair.child_data
    _require(all(type(b) is bytes for b in (p, c, pd, cd)), "input.bytes", "immutable bytes required")
    _require(len(p) == len(c) and len(p) >= LIMIT - BASE, "code.length", "CODE extent mismatch or truncation")
    _require(p[DISPATCH - BASE:LIMIT - BASE] == bytes(LIMIT - DISPATCH),
             "code.free_page", "the entire parent insertion window must be zero")
    entry = sections[".outer_entry"].data
    _require(p[PUBLIC - BASE:PUBLIC - BASE + 4] == _PROLOGUE, "gate.public", "parent prologue mismatch")
    _check_jal(PUBLIC, _word(entry, 0), DISPATCH, 0, "gate.public")
    gate = sections[".outer_dispatch"].data
    _require((_word(gate, 0), _word(gate, 4), gate[12:16]) == (0x00253713, 0x00070463, _PROLOGUE),
             "gate.selector", "expected unsigned a0 < 2 branch and exact fallback replay")
    _check_jal(DISPATCH + 8, _word(gate, 8), BODY, 0, "gate.selector")
    _check_jal(DISPATCH + 16, _word(gate, 16), PUBLIC + 4, 0, "gate.selector")
    callers = _edges(pair, _CALLERS, "code.caller")
    band_edges = _edges(pair, _BAND_EDGES, "code.band_edge")
    calls, counts = _helper_calls(sections[".outer_text"].data)
    retained = {}
    for name, start, end, _ in _RETAINED:
        b = p[start - BASE:end - BASE]
        _require(b == c[start - BASE:end - BASE], "code.retained", f"{name} differs")
        retained[name] = {"start": start, "end": end, "sha256": sha256(b).hexdigest()}

    last, changed, complement, section_report = 0, 0, [], {}
    for name, pc, n, _ in _LAYOUT:
        off = pc - BASE
        _require(p[last:off] == c[last:off], "code.unchanged", f"delta in [{BASE + last:#x}, {pc:#x})")
        if last < off:
            complement.append([BASE + last, pc])
        s = sections[name]
        _require(c[off:off + n] == s.data, "code.overlay", f"CODE does not match exact {name} bytes")
        changed += sum(x != y for x, y in zip(p[off:off + n], s.data))
        section_report[name] = {"pc": pc, "bytes": n, "flags": s.flags, "sha256": sha256(s.data).hexdigest()}
        last = off + n
    _require(p[last:] == c[last:], "code.unchanged", f"delta at/after {BASE + last:#x}")
    if last < len(p):
        complement.append([BASE + last, BASE + len(p)])

    a, b = CODE_SHA_OFFSET, CODE_SHA_OFFSET + 32
    _require(len(pd) == len(cd) and len(pd) >= b, "data.length", "need both complete, equally sized raw DATA files")
    _require(pd[:a] == cd[:a] and pd[b:] == cd[b:], "data.unchanged", "DATA differs outside descriptor CODE hash")
    _require(pd[a:b] == sha256(p).digest() and cd[a:b] == sha256(c).digest(),
             "data.code_sha", "embedded digest does not match corresponding complete CODE")
    return {
        "sections": section_report,
        "symbols": {s.name: {"pc": s.pc, "size": s.size, "section": s.section, "kind": s.kind} for s in linked.symbols},
        "caller_edges": callers,
        "caller_links": {hex(e["pc"]): hex(e["link"]) for e in callers},
        "band_edges": band_edges, "helper_calls": calls, "helper_counts": counts, "retained": retained,
        "source_selectors": [0, 1],
        "code": {"bytes": len(p), "changed_bytes": changed, "parent_page_zero": True,
                 "outside_sections": complement, "outside_sections_bytes": sum(b - a for a, b in complement)},
        "raw_data": {"bytes": len(cd), "code_sha_offset": a, "code_sha_bytes": b - a,
                     "compared_outside_sha_bytes": len(cd) - (b - a),
                     "parent_code_sha": pd[a:b].hex(), "child_code_sha": cd[a:b].hex()},
    }


def _pin(blob, expected, name):
    check = f"pin.{name}"
    _require(type(blob) is bytes, check, "immutable file bytes required")
    _require(isinstance(expected, str) and len(expected) == 64 and
             all(c in "0123456789abcdef" for c in expected), check, "invalid expected SHA-256")
    actual = sha256(blob).hexdigest()
    _require(actual == expected, check, f"SHA-256 mismatch (observed {actual}, expected {expected})")
    return actual


def _validate(inputs: Inputs, expected: Pins):
    checked = {}
    for name in ("parent_code", "parent_data", "child_code", "child_data", "elf", "manifest", "source_lock"):
        owner = inputs.pair if name.startswith(("parent_", "child_")) else inputs
        checked[name] = _pin(getattr(owner, name), getattr(expected, name), name)
    linked = read_w24_elf(inputs.elf)
    pins = dict(expected.sections)
    _require(len(expected.sections) == len(pins) and set(pins) == {s.name for s in linked.sections},
             "pin.sections", "need one independent pin for each named section")
    for s in linked.sections:
        _pin(s.data, pins[s.name], f"section{s.name}")
    report = compare_delta(inputs.pair, linked)
    report["sha256"] = checked
    return report, linked


def validate_pair(inputs: Inputs, expected: Pins) -> dict:
    """Validate with expected pins from a separately trusted source (never from inputs)."""
    return _validate(inputs, expected)[0]


def _read(path: Path) -> bytes:
    try:
        _require(path.is_file(), "input.file", f"not a regular local file: {path}")
        return path.read_bytes()
    except OSError as exc:
        raise ValidationError("input.file", f"cannot read {path}: {exc}") from exc


def _build_record(path, pin, name):
    blob = _read(path)
    _pin(blob, pin, name)
    return json.loads(blob)["build"]


def _checkpoint_pins(root, here):
    w23 = _build_record(root / _W23_HERE / "FULL_PAIR.json", _W23_RECORD, "w23_record")
    w24 = _build_record(here / "PAIR.json", _W24_RECORD, "w24_record")
    _require((w24["parent"], w24["parent_code"], w24["parent_data"], w24["source_lock"], w24["manifest"]) ==
             (_W23_RECORD, w23["code"], w23["data"], w23["source_lock"], _MANIFEST),
             "record.lineage", "W24 is not bound to the direct full W23 raw pair and manifest")
    _require(w24["externals"] == _EXTERNALS and w24["source_selectors"] == [0, 1] and
             w24["caller_links"] == {hex(pc): hex(pc + 4) for pc, _ in _CALLERS},
             "record.contract", "unexpected W24 contract in pinned record")
    declared = w24["sections"]
    _require({name: (s["pc"], s["bytes"]) for name, s in declared.items()} ==
             {name: (pc, n) for name, pc, n, _ in _LAYOUT}, "record.sections", "W24 section record differs")
    _require(set(w24["sources"]) == set(_SOURCES), "record.sources", "wrong W24 source file set")
    source_hashes = {name: _pin(_read(root / "firmware/npu/outer-service" / name), w24["sources"][name], name)
                     for name in _SOURCES}
    pins = Pins(w23["code"], w23["data"], w24["code"], w24["data"], w24["elf"], w24["manifest"],
                w24["source_lock"], tuple((name, s["sha256"]) for name, s in declared.items()))
    return pins, source_hashes


def _flip(blob, index, mask=4):
    return blob[:index] + bytes([blob[index] ^ mask]) + blob[index + 1:]


def _redigest(data, code):
    a = CODE_SHA_OFFSET
    return data[:a] + sha256(code).digest() + data[a + 32:]


def _negative_controls(pair, linked, report):
    rejected = []

    def reject(label, check, trial, image=linked, redigested=False):
        try:
            compare_delta(trial, image)
        except ValidationError as exc:
            _require(exc.check == check, "control.wrong_refusal", f"{label}: expected {check}, got {exc}")
            rejected.append({"name": label, "rejected_by": exc.check, "redigested": redigested})
        else:
            raise ValidationError("control.accepted", label)

    def changed_child(label, pc, check, section=None, mask=4):
        code = _flip(pair.child_code, pc - BASE, mask)
        trial = replace(pair, child_code=code, child_data=_redigest(pair.child_data, code))
        image = linked
        if section is not None:
            image = replace(linked, sections=tuple(replace(s, data=code[s.pc - BASE:s.pc - BASE + len(s.data)])
                                                   if s.name == section else s for s in linked.sections))
        reject(label, check, trial, image, redigested=True)

    for label, pc, check in (
        ("after-public", PUBLIC + 4, "code.unchanged"),
        ("caller-one", _CALLERS[0][0], "code.caller"),
        ("caller-two", _CALLERS[1][0], "code.caller"),
        ("existing-forward", _EXTERNALS["w23_band_forward"], "code.retained"),
        ("existing-publisher", _EXTERNALS["w23_band_publish"], "code.retained"),
        ("past-c", BODY + 490, "code.unchanged"),
        ("core2-check", 0x8400EC7E, "code.retained"),
    ):
        changed_child(label, pc, check)
    changed_child("source-selector", DISPATCH + 4, "gate.selector", ".outer_dispatch")
    publish = [c for c in report["helper_calls"] if c["symbol"] == "w23_band_publish"]
    # Toggle immediate bit 1 in JALR; bit 0 alone is cleared architecturally.
    for label, call in zip(("publisher-target", "second-publisher-target"), publish):
        changed_child(label, call["jump_pc"] + 2, "helper.target", ".outer_text", 0x20)
    reject("mixed-raw-data", "data.code_sha", replace(pair, child_data=pair.parent_data))
    reject("data-prefix", "data.unchanged", replace(pair, child_data=_flip(pair.child_data, 0)))
    if len(pair.child_data) > CODE_SHA_OFFSET + 32:
        reject("data-suffix", "data.unchanged", replace(pair, child_data=_flip(pair.child_data, len(pair.child_data) - 1)))
    return rejected


def actual_inputs(env=None) -> dict:
    """Run the exact-profile comparison and in-memory negative controls on local inputs.

    env defaults to os.environ. All ACTUAL_ENV keys are required. Returns a
    JSON-serializable report only on success; raises ValidationError on refusal.
    """
    env = os.environ if env is None else env
    missing = [key for key in ACTUAL_ENV if not env.get(key)]
    _require(not missing, "input.env", "missing " + ", ".join(missing))
    paths = {key: Path(env[key]) for key in ACTUAL_ENV}
    expected, sources = _checkpoint_pins(paths["W24_ROOT"], paths["W24_HERE"])
    pair = Pair(*(_read(paths[key]) for key in ACTUAL_ENV[2:6]))
    inputs = Inputs(pair, _read(paths["W24_ELF"]), _read(paths["W24_MANIFEST"]), _read(paths["W24_SOURCE_LOCK"]))
    report, linked = _validate(inputs, expected)
    _require(report["code"]["bytes"] == _W23_CODE_SIZE, "code.length", "not the full W23 CODE extent")
    for name, _, _, expected_sha in _RETAINED:
        _require(report["retained"][name]["sha256"] == expected_sha, "pin.retained", f"W23 retained pin mismatch: {name}")
    controls = _negative_controls(pair, linked, report)
    _require(bool(controls), "control.empty", "no comparison controls were executed")
    return {**report, "status": "tested", "tested": True, "negative_controls": controls,
            "negative_control_count": len(controls), "verified_sources": sources,
            "expected_pin_records": {"w23_full_pair": _W23_RECORD, "w24_pair": _W24_RECORD}}


if __name__ == "__main__":
    try:
        print(json.dumps(actual_inputs(), indent=2, sort_keys=True))
    except ValidationError as exc:
        raise SystemExit(f"W24 comparison refused: {exc}") from None
