"""Fixed-site W27 caller provenance for the pinned W26 parent. No I/O."""
from __future__ import annotations

import hashlib
import json

CODE_BASE = 0x84000000
_W26_SHA256 = "633ffee99d979972924b0df35c8d41af48395c3f19cc79b1301bbed55740d91a"  # s1:3, s3:24
_POP = 0x84004D80
_CALLERS = (  # s1:7: listed entry, exact JAL PC
    (0x8400B0A6, 0x8400B100), (0x8400B432, 0x8400B4E0),
    (0x8400B6BA, 0x8400B766), (0x8400B7E8, 0x8400B894),
    (0x8400BD96, 0x8400BDA2), (0x8400BEA8, 0x8400BEB4),
)
_MANIFEST_ID = "52d0b81ef8709eec0b7b8990a659ae3c6e0495661ed256e3e5ea199e2daf1f54"
_HOOKS = (  # s2: site, symbol, before, after, target operand. Both rd=x0.
    (0x84004D80, "npu_emulation_packet_entry", "411117d58fba", "6fb057550100", 0x84080AD4),
    (0x84004D92, "npu_emulation_desc10_packet_guard", "97d68fba", "6f10ed49", 0x840D6230),
)
_MIN_CODE = _CALLERS[-1][1] + 4 - CODE_BASE
_MAX_CODE = 16 << 20  # s3:19


def _unique_keys(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def _check_manifest(raw: bytes) -> None:
    if type(raw) is not bytes or not 0 < len(raw) <= 4096:
        raise ValueError("expected bounded SECONDARY_HOOKS.json bytes")
    expected = dict(manifest=_MANIFEST_ID, hooks=[
        dict(site=pc, symbol=symbol, before=before, after=after, target=target, rd=0)
        for pc, symbol, before, after, target in _HOOKS
    ])
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_keys)
        # Type-sensitive comparison: false and 0.0 must not stand for integer 0.
        canonical = json.dumps(obj, sort_keys=True, allow_nan=False)
    except (ValueError, RecursionError) as exc:
        raise ValueError("invalid SECONDARY_HOOKS.json") from exc
    if canonical != json.dumps(expected, sort_keys=True):
        raise ValueError("SECONDARY_HOOKS.json differs from pinned s2")


def _slice(code: bytes, pc: int, size: int) -> bytes:
    start = pc - CODE_BASE
    if size <= 0 or not 0 <= start <= len(code) - size:
        raise ValueError(f"CODE span at {pc:#x} is out of bounds")
    return code[start:start + size]


def _jal(pc: int, raw: bytes) -> tuple[int, int, int | None]:
    # RV32 with C permits halfword alignment, but this must be a 4-byte JAL.
    if pc & 1 or len(raw) != 4:
        raise ValueError(f"expected a 4-byte JAL at {pc:#x}")
    word = int.from_bytes(raw, "little")
    if (word & 0x7F) != 0x6F:
        raise ValueError(f"expected JAL opcode at {pc:#x}")
    imm = (((word >> 31) & 1) << 20 | ((word >> 21) & 0x3FF) << 1 |
           ((word >> 20) & 1) << 11 | ((word >> 12) & 0xFF) << 12)
    if imm & (1 << 20):
        imm -= 1 << 21
    rd = (word >> 7) & 31
    return rd, (pc + imm) & 0xFFFFFFFF, ((pc + 4) & 0xFFFFFFFF) if rd else None


def _check_local(read_at):
    """Decode only the eight fixed windows; does not assign evidence status."""
    callers, spans = [], []
    for entry, pc in _CALLERS:
        raw = read_at(pc, 4)
        rd, target, link = _jal(pc, raw)
        if target != _POP:
            raise ValueError(f"caller {pc:#x} JAL target {target:#x} is not the pop entry")
        if rd != 1 or link != pc + 4:
            raise ValueError(f"caller {pc:#x} expected rd=x1 and link PC+4")
        callers.append(dict(listed_entry=entry, pc=pc, word_hex=raw.hex(),
                            target=target, rd=rd, link_pc=link))
    for pc, _, _, after, expected_target in _HOOKS:
        expected = bytes.fromhex(after)
        raw = read_at(pc, len(expected))
        if raw != expected:
            raise ValueError(f"replacement span {pc:#x} differs from pinned s2")
        rd, target, link = _jal(pc, raw[:4])
        if (rd, target, link) != (0, expected_target, None):
            raise ValueError(f"replacement at {pc:#x} is not the pinned no-link JAL")
        spans.append(dict(site=pc, end=pc + len(raw), after_hex=raw.hex(),
                          target=target, rd=rd, link_pc=link))
    return callers, spans


def historical_report() -> dict:
    """Source-only classification; no current or runtime evidence."""
    return dict(
        historical=dict(
            source="s1:7", callers=[dict(listed_entry=entry, pc=pc, mnemonic="jal", target=_POP)
                                    for entry, pc in _CALLERS],
            secondary_pop=dict(entry=_POP, before_source="s2 (reference only)", before_spans=[
                dict(site=pc, before_hex=before) for pc, _, before, _, _ in _HOOKS
            ]),
        ),
        current=None,
        observed=dict(status="not_assessed"),
    )


def check_code(code: bytes, *, secondary_hooks_json: bytes | None = None) -> dict:
    """Verify W27_PARENT_CODE raw bytes, or raise ValueError without a report.

    Optional JSON corroborates the embedded s2 record; it cannot supply a pin.
    A successful check adds static CODE evidence, never runtime observations.
    """
    if type(code) is not bytes or not _MIN_CODE <= len(code) <= _MAX_CODE:
        raise ValueError("expected bounded immutable raw W26 CODE bytes")
    digest = hashlib.sha256(code).hexdigest()
    if digest != _W26_SHA256:
        raise ValueError("raw CODE does not match the pinned W26 SHA-256")
    if secondary_hooks_json is not None:
        _check_manifest(secondary_hooks_json)
    callers, spans = _check_local(lambda pc, size: _slice(code, pc, size))
    report = historical_report()
    report["current"] = dict(
        basis="pinned_static_CODE", image="W26 (W27_PARENT_CODE)", code_base=CODE_BASE,
        sha256=digest, manifest_id=_MANIFEST_ID,
        secondary_hooks_file_checked=secondary_hooks_json is not None,
        callers=callers, secondary_pop=dict(entry=_POP, status="redirected", spans=spans),
    )
    return report
