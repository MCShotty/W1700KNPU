"""Static verification of the named cold-prefix -> cold-init-leaves pair.

Pass immutable, locally allowlisted bytes. This module has no file, process,
loader, emulator, or device interface. The public verifier takes no pin overrides.
"""

from dataclasses import dataclass
from hashlib import sha256
import json
from struct import unpack_from
from typing import Optional


class VerificationError(ValueError):
    """The inputs do not satisfy the named static integrity contract."""


@dataclass(frozen=True)
class Inputs:
    prefix_code: bytes
    leaf_code: bytes
    prefix_raw_data: bytes
    leaf_raw_data: bytes
    selected_manifest: bytes
    prefix_published_data: Optional[bytes] = None
    leaf_published_data: Optional[bytes] = None


@dataclass(frozen=True)
class _Pins:
    prefix_code: str
    leaf_code: str
    prefix_raw_data: str
    leaf_raw_data: str
    selected_manifest: str
    prefix_section: str
    relinked_prefix_section: str
    leaf_section: str
    prefix_published_data: str
    leaf_published_data: str


# Prefix raw identities agree in s3 build.parent_*, s5 build/candidate, and
# s6 evidence. Leaf raw identities are from s3 build/candidate. For each CODE,
# the build and corresponding candidate loader "copied" pins are identical.
# Published DATA pins are candidate.runtime_data, not the raw DATA pins or
# s3's loader.rows.parent (which is not the cold-prefix parent).
_RECEIPT_PINS = _Pins(
    prefix_code="5dcbef257985527494e65fee8f727839fdb00af6018dbaa597d71259e82cedf2",
    leaf_code="27be42175bf845f0580f2897176a6b0712eed65ff91200ee1f42e5ec44ee701c",
    prefix_raw_data="bf3c48860d8f68c1f035a231bade0c02e5106b8f110be5267ea339b0ccf23d0d",
    leaf_raw_data="3ce199e557fa135875b30ac5b0ad180ca5313b06dfbb0b09d3aa6f02e66cc6f2",
    selected_manifest="52d0b81ef8709eec0b7b8990a659ae3c6e0495661ed256e3e5ea199e2daf1f54",
    prefix_section="9c1a7a421570cbc0aad22843a6ad07daea343e1a4d3927ac368181188148a2d0",
    relinked_prefix_section="434bf743069212b2499030b4cd9d9ef8473f6d18dd9e8f2fcdea6cfa7690e4c2",
    leaf_section="7a9bdb2a9357d237e769688c475a81fa7e1ab5538962a3f481eebdfea050974a",
    prefix_published_data="720f2d4df0e529b3274370e761ccbb1186edb80789525b509c144c78e2bb0b6b",
    leaf_published_data="ed315171418a8772860cd7d8008d70d8ed8dad32a707b2e8c710da14e0aa67cd",
)

# s3 build, s5 build, s6 evidence, s7 placement. All spans are half-open.
CODE_BYTES = 1099244
DATA_BYTES = 25728
CODE_DIGEST = (25664, 25696)
HOOK_PC = 2214650678
HOOK = bytes.fromhex("6f70a42c")
GATE_JAL_PC = 2214650746
GATE_ENTRY = 2214883328
ENTRY = 0x84055600
SETUP = ENTRY + 16
PREFIX_END = ENTRY + 194
LEAF = 0x84055800
LEAF_END = LEAF + 536
LIMIT = 0x84056000
OLD_AUX = 2214631452
OLD_FIRST = 2214646176
OLD_SECOND = 2214646228
RX_ENTRY = 2214633416
PRIMARY_ENTRY = 2214634428

# s6 helper_call_sites records the JALR PC, not the AUIPC PC. New entries
# and extents are from s3 build.symbols, with the bindings from s7.
REDIRECTS = (
    ("w17_first", 2214942242, OLD_FIRST, "l2", 2214942720, 56),
    ("w17_second", 2214942258, OLD_SECOND, "tables", 2214942776, 230),
    ("w17_aux_init", 2214942378, OLD_AUX, "aux", 2214943006, 250),
)
RETAINED_CALLS = (
    ("w17_lookup", 2214942274, 2214656690),
    ("w17_diag", 2214942310, 2214611188),
    ("w17_lookup", 2214942326, 2214656690),
    ("w17_diag", 2214942362, 2214611188),
    ("w17_primary_init", 2214942370, PRIMARY_ENTRY),
    ("w17_rx_init", 2214942386, RX_ENTRY),
)


def _need(ok, message):
    if not ok:
        raise VerificationError(message)


def _pin(blob, expected, label, size=None):
    _need(type(blob) is bytes, f"{label}: expected immutable bytes")
    _need(size is None or len(blob) == size, f"{label}: wrong length")
    digest = sha256(blob)
    _need(digest.hexdigest() == expected, f"{label}: SHA-256 mismatch")
    return digest.digest()


def _code_base(code, prefix_pin):
    # A CODE load base is not enumerated in the catalogue. Recover its
    # translation from the pinned detour and pinned 194-byte wrapper at the
    # receipt's VA separation; reject absent or ambiguous anchors.
    matches = []
    hook_at = code.find(HOOK)
    n = PREFIX_END - ENTRY
    while hook_at != -1:
        start = hook_at + ENTRY - HOOK_PC
        if 0 <= start <= len(code) - n:
            if sha256(code[start:start + n]).hexdigest() == prefix_pin:
                matches.append(HOOK_PC - hook_at)
        hook_at = code.find(HOOK, hook_at + 1)
    _need(len(matches) == 1, "prefix CODE: expected one detour/wrapper anchor")
    base = matches[0]
    _need(0 <= base <= 2214611188 and base % 2 == 0 and
          LEAF_END <= base + len(code) <= 1 << 32, "CODE: invalid VA mapping")
    return base


def _offset(code, base, pc, size):
    off = pc - base
    _need(0 <= off and 0 <= size and off + size <= len(code),
          f"CODE: span outside image at {pc:#010x}")
    return off


def _signed(n, bits):
    return (n ^ (1 << (bits - 1))) - (1 << (bits - 1))


def _call_target(code, base, jalr, label):
    pc = jalr - 4
    _need(SETUP <= pc and jalr + 4 <= PREFIX_END and pc % 2 == 0,
          f"{label}: invalid call window")
    u, j = unpack_from("<II", code, _offset(code, base, pc, 8))
    # These masks check opcodes, AUIPC rd, JALR funct3, JALR rs1 and rd.
    _need((u & 0xfff) == 0x097 and (j & 0xfffff) == 0x080e7,
          f"{label}: expected AUIPC ra / JALR ra, (ra)")
    unmasked = (pc + (_signed(u >> 12, 20) << 12) + _signed(j >> 20, 12)) & 0xffffffff
    target = unmasked & 0xfffffffe
    # JALR would clear bit 0; the linked displacement to an even symbol
    # must itself be even. Do not accept an odd alias as a permitted edit.
    _need(unmasked == target, f"{label}: odd pre-mask JALR target")
    return target


def _jal_target(code, base, pc, label):
    w, = unpack_from("<I", code, _offset(code, base, pc, 4))
    _need((w & 0x7f) == 0x6f, f"{label}: expected JAL")
    imm = ((w >> 31) << 20) | (((w >> 12) & 0xff) << 12)
    imm |= (((w >> 20) & 1) << 11) | (((w >> 21) & 0x3ff) << 1)
    return (pc + _signed(imm, 21)) & 0xffffffff


def _check_reservations(manifest):
    # s4 uses exactly these two lists. Authenticate the manifest's original
    # bytes before parsing; no manifest-supplied paths or entry points.
    try:
        obj = json.loads(manifest)
        sections = obj["sections"]
        occupied = obj["memory_layout"]["occupied"]
    except (KeyError, TypeError, ValueError) as exc:
        raise VerificationError("selected manifest: missing/invalid reservations") from exc
    for rows in (sections, occupied):
        _need(isinstance(rows, list), "selected manifest: expected reservation list")
        for row in rows:
            _need(isinstance(row, dict), "selected manifest: expected reservation object")
            lo, hi = row.get("start"), row.get("end")
            _need(type(lo) is int and type(hi) is int and 0 <= lo <= hi,
                  "selected manifest: invalid reservation interval")
            _need(not (lo < hi and lo < LEAF_END and LEAF < hi),
                  f"leaf overlaps manifest reservation [{lo:#x}, {hi:#x})")


def _same(before, after, lo, hi, origin, label):
    if before[lo:hi] != after[lo:hi]:
        at = next(i for i in range(lo, hi) if before[i] != after[i])
        raise VerificationError(f"{label}: unexpected byte delta at {origin + at:#x}")


def _check_code(before, after, base, pins):
    _need(ENTRY < SETUP < PREFIX_END <= LEAF < LEAF_END <= LIMIT,
          "invalid prefix/leaf placement")
    _need(_jal_target(before, base, HOOK_PC, "prefix detour") == ENTRY,
          "prefix detour: target mismatch")
    for code, role in ((before, "prefix"), (after, "leaf")):
        _need(_jal_target(code, base, GATE_JAL_PC, role + " gate call") == GATE_ENTRY,
              f"{role} gate call: target mismatch")

    reports = []
    holes = [(LEAF, LEAF_END)]
    symbol_cursor = LEAF
    for name, jalr, old, symbol, new, size in REDIRECTS:
        _need(new == symbol_cursor and size > 0 and new % 2 == 0,
              f"{symbol}: bad leaf symbol span")
        symbol_cursor += size
        a = _call_target(before, base, jalr, f"prefix {name}")
        b = _call_target(after, base, jalr, f"leaf {name}")
        _need(a == old, f"prefix {name}: target {a:#x}, expected {old:#x}")
        _need(b == new, f"leaf {name}: target {b:#x}, expected {new:#x}")
        holes.append((jalr - 4, jalr + 4))
        reports.append(dict(helper=name, leaf_symbol=symbol, auipc=jalr - 4,
                            jalr=jalr, old_target=a, new_target=b))
    _need(symbol_cursor == LEAF_END, "leaf symbols do not cover the pinned section")
    for name, jalr, target in RETAINED_CALLS:
        for code, role in ((before, "prefix"), (after, "leaf")):
            actual = _call_target(code, base, jalr, f"{role} {name}")
            _need(actual == target, f"{role} {name}: retained target changed")

    # Compare the WHOLE inherited CODE below ENTRY. These are comparison
    # envelopes, not claims of symbol end addresses. This protects the old
    # bodies (not only their entries), RX including both fences, and the full
    # gate (not only its incoming JAL). No named exact body/fence extents from
    # s4's imported metadata are available in the catalogue.
    envelopes = (
        (base, OLD_AUX, "inherited low CODE"),
        (OLD_AUX, RX_ENTRY, "original aux envelope"),
        (RX_ENTRY, OLD_FIRST, "original RX envelope (both fences)"),
        (OLD_FIRST, OLD_SECOND, "original first envelope"),
        (OLD_SECOND, GATE_ENTRY, "original second and selected caller envelope"),
        (GATE_ENTRY, ENTRY, "retained gate envelope"),
    )
    for lo, hi, label in envelopes:
        off = _offset(before, base, lo, hi - lo)
        _same(before, after, off, off + hi - lo, base, label)

    # Cover the rest, including the bridge, the prefix-to-leaf gap, the CODE
    # tail, and any inherited code outside the labeled envelopes. The masks
    # and decoded targets constrain the bits inside each relocation hole.
    cursor = ENTRY - base
    for lo, hi in sorted(holes):
        off = _offset(before, base, lo, hi - lo)
        _need(cursor <= off and lo < hi, "overlapping/invalid CODE allowlist")
        _same(before, after, cursor, off, base, "CODE outside relocation and leaf spans")
        cursor = hi - base
    _same(before, after, cursor, len(before), base, "CODE outside relocation and leaf spans")

    leaf_at = LEAF - base
    _need(before[leaf_at:leaf_at + LEAF_END - LEAF] == bytes(LEAF_END - LEAF),
          "parent leaf reservation is not zero-filled")
    _pin(after[ENTRY - base:PREFIX_END - base], pins.relinked_prefix_section,
         "relinked prefix section")
    _pin(after[leaf_at:LEAF_END - base], pins.leaf_section, "leaf section")
    return reports


def verify(inputs: Inputs):
    """Return a static integrity report, or raise VerificationError.

    CODE can be the copied or raw view (the named receipts pin both to the
    same bytes). Raw DATA is required. Optionally supply both published DATA
    views as well; these are separately authenticated, not raw-diff inputs.
    """
    return _verify(inputs, _RECEIPT_PINS)


def _verify(i, pins):
    # The private pin parameter lets hosted synthetic tests exercise byte
    # checks even with refreshed fixture digests. It is not a public override.
    before, after = i.prefix_code, i.leaf_code
    pd, ld = i.prefix_raw_data, i.leaf_raw_data
    p_hash = _pin(before, pins.prefix_code, "prefix CODE", CODE_BYTES)
    l_hash = _pin(after, pins.leaf_code, "leaf CODE", CODE_BYTES)
    _pin(pd, pins.prefix_raw_data, "prefix raw DATA", DATA_BYTES)
    _pin(ld, pins.leaf_raw_data, "leaf raw DATA", DATA_BYTES)
    _pin(i.selected_manifest, pins.selected_manifest, "selected manifest")
    _check_reservations(i.selected_manifest)
    base = _code_base(before, pins.prefix_section)
    relocations = _check_code(before, after, base, pins)

    lo, hi = CODE_DIGEST
    _need(pd[lo:hi] == p_hash, "prefix raw DATA: stale/wrong embedded CODE digest")
    _need(ld[lo:hi] == l_hash, "leaf raw DATA: stale/wrong embedded CODE digest")
    _same(pd, ld, 0, lo, 0, "raw DATA outside CODE digest field")
    _same(pd, ld, hi, DATA_BYTES, 0, "raw DATA outside CODE digest field")

    p_pub, l_pub = i.prefix_published_data, i.leaf_published_data
    _need((p_pub is None) == (l_pub is None), "supply both published DATA views or neither")
    if p_pub is not None:
        _pin(p_pub, pins.prefix_published_data, "prefix published DATA")
        _pin(l_pub, pins.leaf_published_data, "leaf published DATA")
    return dict(static_raw_integrity="verified", code_base=base,
                relocations=relocations, leaf_range=(LEAF, LEAF_END),
                raw_data_code_digest_range=CODE_DIGEST, gate_entry=GATE_ENTRY,
                rx_entry=RX_ENTRY,
                published_data_identity="verified" if p_pub is not None else "not supplied",
                physical_readiness="not assessed", receipt_production_selected=False)
