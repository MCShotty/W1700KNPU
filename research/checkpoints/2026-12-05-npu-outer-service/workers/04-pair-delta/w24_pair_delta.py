"""Offline W23-full -> W24 public-outer byte comparison (Python >= 3.10).

Use validate_elf for a linked artifact, or validate_sections with a complete
allocated-section inventory. A Review is an independent reference, not a
report from the producer under test. There is no build or runtime component.
"""

from dataclasses import dataclass, field
from hashlib import sha256
from io import BytesIO


CODE_BASE = 0x84000000
CODE_END = 0x8410C5EC  # Exclusive; LINKED.json full composition coverage.
CODE_SIZE = CODE_END - CODE_BASE
CODE_SHA_OFFSET = 0x6440  # Offset in raw DATA, not in CODE.
CODE_SHA_END = CODE_SHA_OFFSET + 32
PUBLIC_ENTRY = 0x84009DA4
TEXT_START = 0x84058800
C_FORWARD = 0x84057400
C_PUBLISH = 0x84057200
RX = 0x6  # SHF_ALLOC | SHF_EXECINSTR, with no other bits.

# FULL_PAIR.json build.{code,data,source_lock}, not loader.runtime_data.
_W23_CODE = "55b5e9ad759c7b4b0b8af32e8ff560b41c0726207d06614baf92d5c4c13500ac"
_W23_DATA = "b7306eda09ed97eeeeaa40b52bc6790bf682e5595d87e6c7521a85df2a467125"
_SOURCE_LOCK = "fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105"

# PC -> target, from the full stage of LINKED.json. All are 4-byte JAL x1.
_W23_CALLS = (
    (0x84009EB6, C_FORWARD),
    (0x84009F58, C_PUBLISH),
    (0x84009F9E, C_PUBLISH),
    (0x84009E74, 0x84004C16),
)
_U32 = 0xFFFF_FFFF


class ValidationError(ValueError):
    """The artifacts or the independent review do not meet the contract."""


@dataclass(frozen=True)
class Section:
    """One allocated section, with its unmodified file bytes."""

    name: str
    address: int
    flags: int
    kind: str  # ELF type name, e.g. 'SHT_PROGBITS'.
    data: bytes


@dataclass(frozen=True, kw_only=True)
class Review:
    """Independently reviewed W24 layout and reference text.

    window_end is exclusive, with fixed start TEXT_START. The two service PCs
    are the starts of direct transfers in that text, not claimed results.
    text_sha256 must be the lowercase hex digest of the reviewed text bytes.
    """

    window_end: int
    entry_name: str
    text_name: str
    text_size: int
    text_sha256: str
    forward_pc: int
    publish_pc: int


@dataclass(frozen=True)
class Transfer:
    pc: int
    size: int
    rd: int
    target: int
    link: int | None  # None means no link register is written by the jump.


@dataclass(frozen=True)
class ByteComparison:
    """Successful comparison; CODE ranges are VAs, DATA ranges are offsets."""

    parent_code_sha256: str
    parent_raw_data_sha256: str
    child_code_sha256: str
    child_raw_data_sha256: str
    source_lock_sha256: str
    allowed_code_ranges: tuple[tuple[int, int], ...]
    equal_code_ranges: tuple[tuple[int, int], ...]
    parent_zero_window: tuple[int, int]
    raw_data_code_sha_range: tuple[int, int]
    old_public_word: bytes
    public_jump: Transfer
    retained_calls: tuple[Transfer, ...]
    service_edges: tuple[Transfer, ...]  # In forward, publisher order.
    evidence: str = field(default="artifact-byte-comparison", init=False)


def _need(condition: bool, why: str) -> None:
    if not condition:
        raise ValidationError(why)


def _name_ok(name: str) -> bool:
    return type(name) is str and bool(name) and "\0" not in name


def _check_review(r: Review) -> None:
    _need(type(r) is Review, "expected an independent Review")
    _need(_name_ok(r.entry_name) and _name_ok(r.text_name) and
          r.entry_name != r.text_name, "invalid reviewed section names")
    _need(type(r.window_end) is int and TEXT_START < r.window_end <= CODE_END and
          r.window_end % 2 == 0, "invalid reviewed text window")
    _need(type(r.text_size) is int and 0 < r.text_size <= r.window_end - TEXT_START and
          r.text_size % 2 == 0, "reviewed text size exceeds the window or is invalid")
    h = r.text_sha256
    _need(type(h) is str and len(h) == 64 and all(c in "0123456789abcdef" for c in h),
          "invalid reviewed text SHA-256")
    for pc in (r.forward_pc, r.publish_pc):
        _need(type(pc) is int and TEXT_START <= pc <= TEXT_START + r.text_size - 4 and
              pc % 2 == 0, "reviewed service PC is not inside text")
    _need(r.forward_pc != r.publish_pc, "service PCs must be distinct")


def _check_sections(sections: tuple[Section, ...], r: Review) -> tuple[Section, Section]:
    _need(type(sections) is tuple and len(sections) == 2,
          "expected exactly two allocated sections")
    by_name = {}
    for sec in sections:
        _need(type(sec) is Section and _name_ok(sec.name), "invalid section record")
        _need(sec.name not in by_name, "duplicate allocated section name")
        _need(type(sec.flags) is int and sec.flags == RX and
              type(sec.kind) is str and sec.kind == "SHT_PROGBITS",
              f"{sec.name}: expected file-backed RX PROGBITS")
        _need(type(sec.address) is int and type(sec.data) is bytes,
              f"{sec.name}: expected integer VA and immutable bytes")
        by_name[sec.name] = sec
    _need(set(by_name) == {r.entry_name, r.text_name}, "unexpected allocated section names")
    gate, text = by_name[r.entry_name], by_name[r.text_name]
    _need(gate.address == PUBLIC_ENTRY and len(gate.data) == 4,
          "entry section must be exactly four bytes at the public entry")
    _need(text.address == TEXT_START and len(text.data) == r.text_size,
          "text section does not have the exact reviewed address and size")
    _need(sha256(text.data).hexdigest() == r.text_sha256,
          "text section SHA-256 does not match the independent reference")
    return gate, text


def _word(b: bytes | memoryview, off: int, size: int = 4) -> int:
    return int.from_bytes(b[off:off + size], "little")


def _width(parcel: int) -> int:
    # RV32IMAC instruction-length prefix, not a legality or behavior check.
    if parcel & 3 != 3:
        return 2
    return 4 if parcel & 0x1F != 0x1F else 0


def _signed(x: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (x ^ sign) - sign


def _transfer(pc: int, size: int, rd: int, target: int) -> Transfer:
    return Transfer(pc, size, rd, target & _U32, ((pc + size) & _U32) if rd else None)


def _jal(pc: int, w: int) -> Transfer | None:
    if w & 0x7F != 0x6F:
        return None
    imm = ((w >> 31) << 20 | ((w >> 12) & 0xFF) << 12 |
           ((w >> 20) & 1) << 11 | ((w >> 21) & 0x3FF) << 1)
    return _transfer(pc, 4, (w >> 7) & 31, pc + _signed(imm, 21))


def _service_edge(text: bytes, pc: int, target: int) -> Transfer:
    off = pc - TEXT_START  # Range and instruction boundary checked by caller.
    w = _word(text, off)
    edge = _jal(pc, w)
    if edge is None:
        op, base_reg = w & 0x7F, (w >> 7) & 31
        _need(op in (0x17, 0x37) and base_reg != 0 and off + 8 <= len(text),
              f"no supported direct transfer at 0x{pc:08x}")
        w2 = _word(text, off + 4)
        _need(w2 & 0x707F == 0x67 and (w2 >> 15) & 31 == base_reg,
              f"missing matching JALR at 0x{pc + 4:08x}")
        base = pc if op == 0x17 else 0  # AUIPC or LUI respectively.
        dest = (base + _signed(w & 0xFFFFF000, 32) + _signed(w2 >> 20, 12)) & 0xFFFF_FFFE
        edge = _transfer(pc, 8, (w2 >> 7) & 31, dest)
    _need(edge.rd in (0, 1) and edge.target == target,
          f"incorrect service transfer at 0x{pc:08x}: rd={edge.rd}, target=0x{edge.target:08x}")
    return edge


def _service_edges(text: bytes, r: Review) -> tuple[Transfer, Transfer]:
    missing = {r.forward_pc, r.publish_pc}
    off = 0
    while off < len(text):
        missing.discard(TEXT_START + off)
        size = _width(_word(text, off, 2))
        _need(size != 0 and off + size <= len(text),
              f"unsupported or truncated text instruction at 0x{TEXT_START + off:08x}")
        off += size
    _need(not missing, "service PC is not on a text instruction boundary")
    forward = _service_edge(text, r.forward_pc, C_FORWARD)
    publish = _service_edge(text, r.publish_pc, C_PUBLISH)
    a, b = sorted((forward, publish), key=lambda e: e.pc)
    _need(a.pc + a.size <= b.pc, "service transfers overlap")
    return forward, publish


def _same(a: memoryview, b: memoryview, lo: int, hi: int, base: int, label: str) -> None:
    if a[lo:hi] != b[lo:hi]:
        first = next(i for i in range(lo, hi) if a[i] != b[i])
        raise ValidationError(f"{label} at 0x{base + first:x}")


def validate_sections(*, parent_code: bytes, parent_raw_data: bytes, child_code: bytes,
                      child_raw_data: bytes, source_lock: bytes, sections: tuple[Section, ...],
                      review: Review) -> ByteComparison:
    """Compare actual artifacts against the fixed W23 pins and reviewed overlay.

    `sections` must be the complete allocated inventory, not a filtered list
    of just the desired edits. For file input prefer validate_elf, which obtains
    that inventory itself. All inputs are read-only. Failure raises ValidationError.
    """
    for name, blob in (("parent_code", parent_code), ("parent_raw_data", parent_raw_data),
                       ("child_code", child_code), ("child_raw_data", child_raw_data),
                       ("source_lock", source_lock)):
        _need(type(blob) is bytes, f"{name} must be immutable bytes")
    _need(len(parent_code) == len(child_code) == CODE_SIZE, "wrong CODE length")
    _need(len(parent_raw_data) == len(child_raw_data) >= CODE_SHA_END, "wrong raw DATA length")
    pc_hash = sha256(parent_code)
    pd_hash, lock_hash = sha256(parent_raw_data).hexdigest(), sha256(source_lock).hexdigest()
    _need(pc_hash.hexdigest() == _W23_CODE, "W23 full CODE pin mismatch")
    _need(pd_hash == _W23_DATA, "W23 full raw DATA pin mismatch")
    _need(lock_hash == _SOURCE_LOCK, "source lock pin mismatch")
    _check_review(review)
    gate, text = _check_sections(sections, review)

    p, c = memoryview(parent_code), memoryview(child_code)
    g, t = PUBLIC_ENTRY - CODE_BASE, TEXT_START - CODE_BASE
    old_public = parent_code[g:g + 4]
    _need(_width(_word(old_public, 0, 2)) == 4, "parent public first instruction is not 32-bit")
    jump = _jal(PUBLIC_ENTRY, _word(gate.data, 0))
    _need(jump is not None and jump.rd == 0 and jump.target == TEXT_START,
          "public entry must be a non-linking JAL to the text start")
    _need(old_public != gate.data, "public entry was not replaced")
    _need(not any(p[t:review.window_end - CODE_BASE]), "parent text window is not all zero")

    text_end = TEXT_START + len(text.data)
    allowed = ((PUBLIC_ENTRY, PUBLIC_ENTRY + 4), (TEXT_START, text_end))
    equal = ((CODE_BASE, PUBLIC_ENTRY), (PUBLIC_ENTRY + 4, TEXT_START), (text_end, CODE_END))
    for sec in (gate, text):
        off = sec.address - CODE_BASE
        _need(c[off:off + len(sec.data)] == sec.data, f"child CODE differs from section {sec.name}")
    for lo, hi in equal:
        _same(p, c, lo - CODE_BASE, hi - CODE_BASE, CODE_BASE, "unexpected CODE delta")

    calls = []
    for pc, target in _W23_CALLS:
        # The complement comparison includes all four bytes of each call.
        edge = _jal(pc, _word(p, pc - CODE_BASE))
        _need(edge is not None and (edge.rd, edge.target, edge.link) == (1, target, pc + 4),
              f"incorrect retained W23 call at 0x{pc:08x}")
        calls.append(edge)
    services = _service_edges(text.data, review)

    pd, cd = memoryview(parent_raw_data), memoryview(child_raw_data)
    cc_hash = sha256(child_code)
    _need(pd[CODE_SHA_OFFSET:CODE_SHA_END] == pc_hash.digest(), "parent raw DATA CODE SHA-256 mismatch")
    _need(cd[CODE_SHA_OFFSET:CODE_SHA_END] == cc_hash.digest(), "child raw DATA CODE SHA-256 mismatch")
    _same(pd, cd, 0, CODE_SHA_OFFSET, 0, "unexpected raw DATA delta")
    _same(pd, cd, CODE_SHA_END, len(pd), 0, "unexpected raw DATA delta")

    return ByteComparison(
        parent_code_sha256=pc_hash.hexdigest(), parent_raw_data_sha256=pd_hash,
        child_code_sha256=cc_hash.hexdigest(), child_raw_data_sha256=sha256(child_raw_data).hexdigest(),
        source_lock_sha256=lock_hash, allowed_code_ranges=allowed, equal_code_ranges=equal,
        parent_zero_window=(TEXT_START, review.window_end), raw_data_code_sha_range=(CODE_SHA_OFFSET, CODE_SHA_END),
        old_public_word=old_public, public_jump=jump, retained_calls=tuple(calls), service_edges=services,
    )


def read_allocated_sections(elf_bytes: bytes) -> tuple[Section, ...]:
    """Extract all SHF_ALLOC section bytes from a linked ELF32 LE RISC-V file.

    No program-header mapping, relocation, decompression, or zero-fill. This
    W24 contract permits only nonempty, file-backed RX PROGBITS allocations.
    """
    _need(type(elf_bytes) is bytes, "ELF must be immutable bytes")
    try:
        from elftools.elf.elffile import ELFFile
    except ImportError as exc:
        raise ValidationError("pyelftools is required for ELF input") from exc

    try:
        elf = ELFFile(BytesIO(elf_bytes))
        _need((elf.elfclass, elf.little_endian, elf["e_machine"], elf["e_type"]) ==
              (32, True, "EM_RISCV", "ET_EXEC"), "expected a linked ELF32 LE RISC-V executable")
        shoff, count = elf["e_shoff"], elf.num_sections()
        table_end = shoff + 40 * count
        _need(elf["e_shentsize"] == 40 and count > 0 and 52 <= shoff < table_end <= len(elf_bytes),
              "ELF section header table is not fully file-backed")
        out, spans = [], []
        for s in elf.iter_sections():
            flags = s["sh_flags"]
            if not flags & 2:
                continue  # Do not skip empty or inconvenient allocations.
            kind, at, off, size = (s[k] for k in ("sh_type", "sh_addr", "sh_offset", "sh_size"))
            _need(kind == "SHT_PROGBITS" and flags == RX and size > 0,
                  f"{s.name}: expected nonempty file-backed RX PROGBITS")
            end = off + size
            _need(52 <= off < end <= len(elf_bytes) and (end <= shoff or off >= table_end),
                  f"{s.name}: invalid ELF section file extent")
            spans.append((off, end))
            out.append(Section(s.name, at, flags, kind, elf_bytes[off:end]))
        spans.sort()
        _need(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), "overlapping ELF section file extents")
        return tuple(out)
    except ValidationError:
        raise
    except Exception as exc:  # Normalize parser failures only at this boundary.
        raise ValidationError("malformed ELF section inventory") from exc


def validate_elf(*, parent_code: bytes, parent_raw_data: bytes, child_code: bytes,
                 child_raw_data: bytes, source_lock: bytes, elf_bytes: bytes,
                 review: Review) -> ByteComparison:
    """Like validate_sections, but extract the complete inventory from ELF."""
    return validate_sections(
        parent_code=parent_code, parent_raw_data=parent_raw_data, child_code=child_code,
        child_raw_data=child_raw_data, source_lock=source_lock, review=review,
        sections=read_allocated_sections(elf_bytes),
    )
