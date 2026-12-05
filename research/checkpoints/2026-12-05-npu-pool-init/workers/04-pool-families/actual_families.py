"""Read-only W25 -> W26 CODE check (s1-s8, s10-s11, s15). No image execution.

The listing templates are fixed expected RV32IMAC bytes, not a decoder for
arbitrary programs. Redirect destinations are checked as instruction operands,
never used to read or execute a destination body.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat

import w26_families as f

CODE_BASE = 0x84000000  # raw offset zero; checked by fixed-PC bytes in both pins
WINDOW = (0x84059000, 0x84059800)
MAX_CODE_BYTES = 16 << 20
MAX_PAIR_BYTES = 64 << 10
MAX_SECONDARY_HOOKS_BYTES = 4 << 10
MANIFEST_SHA256 = "52d0b81ef8709eec0b7b8990a659ae3c6e0495661ed256e3e5ea199e2daf1f54"  # s10:33, s15:2
PARENT_SHA256 = "f1ea9aed72bee4f767030946a6c186f931f7e63993d513aff55117c226d150a1"
CHILD_SHA256 = "633ffee99d979972924b0df35c8d41af48395c3f19cc79b1301bbed55740d91a"
SELECTED_SHA256 = "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b"  # s10:196-199, s11:105-110
DIFFERENT_BYTES = 670

# s15: fixed (site, symbol, before, after, target) rows; both have rd=x0.
_SECONDARY_HOOKS = (
    (0x84004D80, "npu_emulation_packet_entry", "411117d58fba", "6fb057550100", 0x84080AD4),
    (0x84004D92, "npu_emulation_desc10_packet_guard", "97d68fba", "6f10ed49", 0x840D6230),
)


def _approved_secondary_hooks():
    return dict(manifest=MANIFEST_SHA256, hooks=[
        dict(site=site, symbol=symbol, before=before, after=after, target=target, rd=0)
        for site, symbol, before, after, target in _SECONDARY_HOOKS
    ])

# s10:7-35,62-124; s11:15-21. Old word is little-endian hex.
# label -> (classifier site, SH PC, join PC, old word, halfwords, route PC, route size)
_LOOPS = {
    "small": ("boot.secondary", 0x84004ED2, 0x84004EDE, "2310f500", 0x4000, 0x84059000, 160),
    "regular": ("boot.regular", 0x84004EF6, 0x84004F02, "2310f500", 0x7000, 0x840590A0, 160),
    "zero": ("boot.scratch", 0x84004F1E, 0x84004F28, "23900700", 0x7000, 0x84059140, 160),
    "reset": ("reinit.secondary", 0x84004E42, 0x84004E4E, "2310f700", 0x4000, 0x840591E0, 164),
}
_SECTIONS = {
    ".hook_small": (0x84004ED2, 4, "a0e2daf9503bc5319f09e72a09a4be7b9cc6e7a092dae77e667d829729cca8eb"),
    ".hook_regular": (0x84004EF6, 4, "9ee5f8c9b8a2deae611a3f9f08c9739cf6fd58d30ede45f97527828b3bf2d355"),
    ".hook_zero": (0x84004F1E, 4, "7dc3134822239f261c70a7b17ba81c73699a183014a557191686b0ecd0e66f93"),
    ".hook_reset": (0x84004E42, 4, "cff6f566adc3930b15aa25eb8c4851862fe37460c12b6d0e7c739bda1c66ea68"),
    ".pool_routes": (0x84059000, 644, "91dd3685828f81687d846768c913fa45608691c82d2184cd17800948f3120c06"),
    ".pool_text": (0x84059284, 58, "001831d8e6adb3c6344908edc69e8742e57d0b4365eb5c21fb7fed3f2939db73"),
}


def _approved_build():
    return {
        "parent": "489d2a2dc81a4ba9b5540b029065e9f574048cacafb78834e49ee2148afb854d",
        "parent_code": PARENT_SHA256, "code": CHILD_SHA256, "different_code_bytes": DIFFERENT_BYTES,
        "manifest": MANIFEST_SHA256,
        "loops": {k: dict(site=pc, join=join, old_word=word, halfwords=n)
                  for k, (_, pc, join, word, n, _, _) in _LOOPS.items()},
        "sections": {k: dict(pc=pc, bytes=n, sha256=sha) for k, (pc, n, sha) in _SECTIONS.items()},
        "symbols": {
            **{f"w26_{k}_route": dict(pc=pc, bytes=n) for k, (_, _, _, _, _, pc, n) in _LOOPS.items()},
            "w26_index_fill": dict(pc=0x84059284, bytes=28),
            "w26_zero_fill": dict(pc=0x840592A0, bytes=30),
        },
    }


def _need(condition, message):
    if not condition:
        raise ValueError(message)


def _same(value, expected):
    # Recurse only through the fixed projection; in particular 4.0 != 4 here.
    if type(value) is not type(expected):
        return False
    if type(expected) is dict:
        return len(value) == len(expected) and all(k in value and _same(value[k], v) for k, v in expected.items())
    if type(expected) is list:
        return len(value) == len(expected) and all(_same(a, b) for a, b in zip(value, expected))
    return value == expected


def _check_secondary_hooks_record(record):
    _need(_same(record, _approved_secondary_hooks()), "SECONDARY_HOOKS.json differs from pinned s15")


def _check_pair(pair):
    _need(type(pair) is dict and pair.get("physical") is False and
          pair.get("production_selected") is False, "PAIR is not scoped as approved in s10")
    build, loader = pair.get("build"), pair.get("loader")
    _need(type(build) is dict and type(loader) is dict and loader.get("production_selected") is False,
          "Missing scoped PAIR build/loader metadata")
    for k, v in _approved_build().items():
        _need(_same(build.get(k), v), f"PAIR build.{k} differs from s10")


def _sha(blob):
    return hashlib.sha256(blob).hexdigest()


def _slice(code, pc, size):
    off = pc - CODE_BASE
    _need(0 <= off <= len(code) and 0 <= size <= len(code) - off, "Code slice out of bounds")
    return code[off:off + size]


def _check_delta(parent, child, sections, expected_changes):
    """Exact comparison outside the fixed ranges; hashes inside each range."""
    _need(len(parent) == len(child), "Unequal CODE lengths")
    old, new = memoryview(parent), memoryview(child)
    last = changed = 0
    for pc, size, sha in sorted(sections):
        start = pc - CODE_BASE
        _need(last <= start and 0 < size <= len(old) - start, "Out-of-bounds or overlapping CODE sections")
        end = start + size
        _need(old[last:start] == new[last:start], "CODE differs outside approved sections")
        _need(_sha(new[start:end]) == sha, "Wrong child section content")
        changed += sum(a != b for a, b in zip(old[start:end], new[start:end]))
        last = end
    _need(old[last:] == new[last:], "CODE differs after approved sections")
    _need(changed == expected_changes, "Wrong changed-byte count")
    return changed


# Encoders for only the fixed instructions below. Registers follow RV32 ABI.
Z, RA, SP, GP, S0 = 0, 1, 2, 3, 8
A0, A1, A2, A3, A4, A5 = range(10, 16)
ADDI, ANDI, ORI, SLLI, LHU, LH = 0x13, 0x7013, 0x6013, 0x1013, 0x5003, 0x1003
SH, SW, SUB, SLTU = 0x1023, 0x2023, 0x40000033, 0x3033
ACQ, REL, GET, DELAY = 0x840064B4, 0x8400651C, 0x84005200, 0x8400420A
S_POP, S_PUT, R_POP, R_PUT = 0x3E901B9C, 0x3E901BA8, 0x3E901BB8, 0x3E901BC4
S_CONS, R_CONS, STATS = 0x3E901BA4, 0x3E901BB4, 0x3E901F08


def _i(op, rd, base, imm=0):
    return op | rd << 7 | base << 15 | (imm & 0xfff) << 20


def _s(op, rs, base, imm=0):
    return op | (imm & 31) << 7 | base << 15 | rs << 20 | (imm & 0xfe0) << 20


def _r(op, rd, s1, s2):
    return op | rd << 7 | s1 << 15 | s2 << 20


def _upper(op, rd, imm):
    return op | rd << 7 | (imm & 0xfffff) << 12


def _pcrel(pc, address, base, op, reg):
    delta = address - pc
    hi = (delta + 0x800) >> 12
    enc = _s if op in (SH, SW) else _i
    return _upper(0x17, base, hi), enc(op, reg, base, delta - (hi << 12))


def _j(pc, target, rd=Z):
    d = (target - pc) & 0x1fffff
    return 0x6f | rd << 7 | (d & 0x100000) << 11 | (d & 0x7fe) << 20 | (d & 0x800) << 9 | (d & 0xff000)


def _b(pc, target, s1, s2, ne=False):
    d = (target - pc) & 0x1fff
    return (0x63 | ne << 12 | s1 << 15 | s2 << 20 | (d & 0x1000) << 19 |
            (d & 0x7e0) << 20 | (d & 0x1e) << 7 | (d & 0x800) >> 4)


def _cj(pc, target, link=False):
    d = (target - pc) & 0xfff
    return ((0x2001 if link else 0xa001) | (d & 0x800) << 1 | (d & 0x10) << 7 |
            (d & 0x300) << 1 | (d & 0x400) >> 2 | (d & 0x40) << 1 | (d & 0x80) >> 1 |
            (d & 14) << 2 | (d & 0x20) >> 3)


def _cb(pc, target, rs, nz=False):
    d = (target - pc) & 0x1ff
    return ((0xe001 if nz else 0xc001) | (rs - 8) << 7 | (d & 0x100) << 4 |
            (d & 0x18) << 7 | (d & 0xc0) >> 1 | (d & 6) << 2 | (d & 0x20) >> 3)


def _ci(op, reg, imm):
    return op | reg << 7 | (imm & 31) << 2 | (imm & 32) << 7


def _addi(rd, imm): return _ci(1, rd, imm)
def _li(rd, imm): return _ci(0x4001, rd, imm)
def _lui(rd, imm): return _ci(0x6001, rd, imm)
def _slli(rd, imm): return _ci(2, rd, imm)
def _srli(rd, imm): return _ci(0x8001, rd - 8, imm)
def _mv(rd, rs): return 0x8002 | rd << 7 | rs << 2
def _add(rd, rs): return 0x9002 | rd << 7 | rs << 2
def _and(rd, rs): return 0x8c61 | (rd - 8) << 7 | (rs - 8) << 2
def _or(rd, rs): return 0x8c41 | (rd - 8) << 7 | (rs - 8) << 2


def _cmem(op, reg, base, imm):
    return (op | (base - 8) << 7 | (reg - 8) << 2 | (imm & 0x38) << 7 |
            (imm & 4) << 4 | (imm & 0x40) >> 1)


def _lw(rd, base, imm=0): return _cmem(0x4000, rd, base, imm)
def _sw(rs, base, imm=0): return _cmem(0xc000, rs, base, imm)
def _save(rs, imm): return 0xc002 | rs << 2 | (imm & 0x3c) << 7 | (imm & 0xc0) << 1
def _restore(rd, imm): return 0x4002 | rd << 7 | (imm & 0x20) << 7 | (imm & 0x1c) << 2 | (imm & 0xc0) >> 4


def _words(*words):
    return b"".join(w.to_bytes(4 if w & 3 == 3 else 2, "little") for w in words)


def _index(pc, base, bound):
    return _s(SH, A5, base), _addi(A5, 1), _addi(base, 2), _b(pc + 8, pc, A5, bound, True)


def _boot():  # s2:57-125; include the two distinct publications, bound and clears
    return _words(
        _li(A5, 0x1c), *_pcrel(0x84004e78, S_POP, A4, SW, A5), *_pcrel(0x84004e80, S_POP+4, A5, SW, Z),
        _li(A5, 0x1d), *_pcrel(0x84004e8a, S_PUT, A4, SW, A5), *_pcrel(0x84004e92, S_PUT+4, A5, SW, Z),
        _li(A5, 0x13), *_pcrel(0x84004e9c, R_POP, A4, SW, A5), *_pcrel(0x84004ea4, R_POP+4, A5, SW, Z),
        _li(A5, 0x14), _addi(SP, -16), _i(ADDI, A0, Z, 0x8a), *_pcrel(0x84004eb4, R_PUT, A4, SW, A5),
        _save(RA, 12), *_pcrel(0x84004ebe, R_PUT+4, A5, SW, Z), _save(S0, 8),
        _cj(0x84004ec8, GET, True), _s(SW, A0, GP, 0x7e0), _li(A5, 0), _lui(A4, 4),
        *_index(0x84004ed2, A0, A4),
        _li(A0, 0x12), *_pcrel(0x84004ee0, S_CONS, A5, SH, Z), _s(SH, Z, GP, 0x7d8),
        _cj(0x84004eec, GET, True), _s(SW, A0, GP, 0x7dc), _li(A5, 0), _lui(A4, 7),
        *_index(0x84004ef6, A0, A4),
        *_pcrel(0x84004f02, 0x3e90469c, S0, ADDI, S0), _lw(A5, S0),
        _cb(0x84004f0c, 0x84004f1a, A5, True), _i(ADDI, A0, Z, 100), _j(0x84004f12, DELAY, RA),
        _lw(A5, S0), _cb(0x84004f18, 0x84004f0e, A5), _lui(A4, 0xe), _add(A4, A5),
        _s(SH, Z, A5), _addi(A5, 2), _b(0x84004f24, 0x84004f1e, A4, A5, True),
        _li(A0, 0x1d), _cj(0x84004f2a, GET, True), _restore(RA, 12), _restore(S0, 8),
        *_pcrel(0x84004f30, 0x3e901bc0, A5, SW, A0), *_pcrel(0x84004f38, R_CONS, A5, SH, Z),
        _s(SH, Z, GP, 0x7ec), _li(A0, 0), _addi(SP, 16),
    )


def _reinit():  # s3:28-54; A,B acquire, then A,B release (last no link)
    return _words(
        _addi(SP, -16), *_pcrel(0x84004e1e, S_PUT, A0, ADDI, A0), _save(RA, 12),
        _j(0x84004e28, ACQ, RA), *_pcrel(0x84004e2c, S_POP, A0, ADDI, A0), _j(0x84004e34, ACQ, RA),
        _i(ADDI, A5, GP, 0x7e0), _lw(A4, A5), _lui(A3, 4), _li(A5, 0), *_index(0x84004e42, A4, A3),
        *_pcrel(0x84004e4e, S_PUT, A0, ADDI, A0), *_pcrel(0x84004e56, S_CONS, A5, SH, Z),
        _s(SH, Z, GP, 0x7d8), _j(0x84004e62, REL, RA), _restore(RA, 12),
        *_pcrel(0x84004e68, S_POP, A0, ADDI, A0), _addi(SP, 16), _j(0x84004e72, REL),
    )


def _regular_put():  # entire s4:29-70, so no unknown/skipped word is called original
    counter = 0x3e901bb0
    return _words(
        _addi(SP, -16), _save(S0, 8), _mv(S0, A0), *_pcrel(0x84004b9c, R_PUT, A0, ADDI, A0), _save(RA, 12),
        _j(0x84004ba6, ACQ, RA), _i(LHU, A3, GP, 0x7ec), _i(ADDI, A5, GP, -0x7e8), _lw(A5, A5),
        _i(ADDI, A4, A3, 1), _i(ADDI, A2, GP, 0x7dc), _lw(A1, A2), _slli(A4, 16), _srli(A4, 16),
        *_pcrel(0x84004bc2, counter, A2, ADDI, A2), _lw(A2, A2), _r(SUB, A5, A4, A5),
        _slli(A3, 1), _add(A3, A1), _r(SLTU, A5, Z, A5), *_pcrel(0x84004bd8, STATS, A1, ADDI, A1),
        _r(SUB, A5, Z, A5), _lw(A1, A1), _and(A4, A5), _s(SH, S0, A3), _i(ADDI, A3, A2, 1),
        *_pcrel(0x84004bf0, counter, A5, SW, A3), _s(SH, A4, GP, 0x7ec), _cb(0x84004bfc, 0x84004c04, A1),
        _lw(A5, A1, 0x4c), _addi(A5, 1), _sw(A5, A1, 0x4c), _restore(S0, 8), _restore(RA, 12),
        *_pcrel(0x84004c08, R_PUT, A0, ADDI, A0), _addi(SP, 16), _j(0x84004c12, REL),
    )


def _regular_pop():  # s5:41-103; intrinsic descriptor reference, no endpoint resolution
    return _words(
        _i(0x2073, A2, Z, 0xf14), *_pcrel(0x84004c1a, R_POP, A5, ADDI, A5), _lw(A5, A5),
        _lui(A3, 0x10), _upper(0x37, A4, 0x1ec03), _addi(A3, -1), _slli(A5, 2), _slli(A2, 8),
        _i(ANDI, A5, A5, 0x7c), _and(A2, A3), _i(ADDI, A3, A4, 0x180), _i(ORI, A1, A2, 0x40),
        _or(A3, A5), _sw(A1, A3), _or(A4, A5), _lw(A4, A4), *_pcrel(0x84004c46, R_CONS, A1, LHU, A1),
        _i(ADDI, A4, GP, -0x7e8), _lw(A4, A4), _i(ADDI, A3, A1, 1), _slli(A3, 16), _srli(A3, 16),
        _r(SUB, A4, A3, A4), _r(SLTU, A4, Z, A4), _r(SUB, A4, Z, A4), _and(A3, A4),
        *_pcrel(0x84004c6a, STATS, A0, ADDI, A0), _i(LHU, A4, GP, 0x7ec), _lw(A0, A0),
        _b(0x84004c78, 0x84004cb4, A4, A3), _i(ADDI, A4, GP, 0x7f0), _lw(A4, A4), _addi(A4, 1),
        _s(SW, A4, GP, 0x7f0), _cb(0x84004c88, 0x84004c90, A0), _lw(A4, A0, 0x50), _addi(A4, 1), _sw(A4, A0, 0x50),
        _i(ADDI, A4, GP, 0x7dc), _lw(A4, A4), _slli(A1, 1), _add(A1, A4), _i(LH, A0, A1),
        *_pcrel(0x84004c9e, R_CONS, A4, SH, A3), _upper(0x37, A4, 0x1ec03), _i(ADDI, A4, A4, 0x200),
        _or(A5, A4), _sw(A2, A5), 0x8082,
        _cb(0x84004cb4, 0x84004cbc, A0), _lw(A4, A0, 0x54), _addi(A4, 1), _sw(A4, A0, 0x54),
        _upper(0x37, A4, 0x1ec03), _i(ADDI, A4, A4, 0x200), _or(A5, A4), _sw(A2, A5), _li(A0, -1),
    )


def _secondary_put():  # s6:29-67
    return _words(
        _addi(SP, -16), _save(S0, 8), _mv(S0, A0), *_pcrel(0x84004d14, S_PUT, A0, ADDI, A0), _save(RA, 12),
        _j(0x84004d1e, ACQ, RA), _i(ADDI, A5, GP, 0x7e0), _lw(A3, A5), _i(ADDI, A4, GP, 0x7e4),
        _i(LHU, A5, GP, 0x7d8), _lw(A4, A4), _i(SLLI, A2, A5, 1), _add(A3, A2),
        *_pcrel(0x84004d38, STATS, A2, ADDI, A2), _lw(A2, A2), _addi(A4, 1), _s(SH, S0, A3),
        _addi(A5, 1), _slli(A5, 16), _s(SW, A4, GP, 0x7e4), _srli(A5, 16),
        _cb(0x84004d52, 0x84004d5a, A2), _lw(A4, A2, 0x18), _addi(A4, 1), _sw(A4, A2, 0x18),
        _lui(A4, 4), _r(SUB, A4, A5, A4), _r(SLTU, A4, Z, A4), _r(SUB, A4, Z, A4),
        _restore(S0, 8), _restore(RA, 12), _and(A5, A4), _s(SH, A5, GP, 0x7d8),
        *_pcrel(0x84004d72, S_PUT, A0, ADDI, A0), _addi(SP, 16), _j(0x84004d7c, REL),
    )


def _secondary_pop():  # s7:37-89
    return _words(
        _addi(SP, -16), *_pcrel(0x84004d82, S_POP, A0, ADDI, A0), _save(RA, 12), _save(S0, 8),
        _j(0x84004d8e, ACQ, RA), *_pcrel(0x84004d92, S_CONS, A3, LHU, A3), _i(ADDI, A4, A3, 1),
        _slli(A4, 16), _srli(A4, 16), _lui(A5, 4), _r(SUB, A5, A4, A5), _r(SLTU, A5, Z, A5),
        _r(SUB, A5, Z, A5), _and(A4, A5), *_pcrel(0x84004db2, STATS, A2, ADDI, A2),
        _i(LHU, A5, GP, 0x7d8), _lw(A2, A2), _b(0x84004dc0, 0x84004e04, A5, A4),
        _i(ADDI, A5, GP, 0x7e8), _lw(A5, A5), _addi(A5, 1), _s(SW, A5, GP, 0x7e8),
        _cb(0x84004dd0, 0x84004dd8, A2), _lw(A5, A2, 0x1c), _addi(A5, 1), _sw(A5, A2, 0x1c),
        _i(ADDI, A5, GP, 0x7e0), _lw(A5, A5), _slli(A3, 1), *_pcrel(0x84004de0, S_POP, A0, ADDI, A0),
        _add(A3, A5), _i(LH, S0, A3), *_pcrel(0x84004dee, S_CONS, A5, SH, A4), _j(0x84004df6, REL, RA),
        _mv(A0, S0), _restore(RA, 12), _restore(S0, 8), _addi(SP, 16), 0x8082,
        _cb(0x84004e04, 0x84004e0c, A2), _lw(A5, A2, 0x20), _addi(A5, 1), _sw(A5, A2, 0x20),
        *_pcrel(0x84004e0c, S_POP, A0, ADDI, A0), _j(0x84004e14, REL, RA), _li(S0, -1), _cj(0x84004e1a, 0x84004dfa),
    )


# Fixed local bodies. For the terminal 'ret' with no next PC in the listing,
# check either encoding at end. No helper/getter body is followed.
_SECONDARY_POP_LISTING = ("secondary.pop", 0x84004d80, 0x84004e1c, _secondary_pop(), False)
_LISTINGS = (
    ("boot", 0x84004e76, 0x84004f48, _boot(), True),
    ("reinit.secondary", 0x84004e1c, 0x84004e76, _reinit(), False),
    ("regular.put", 0x84004b96, 0x84004c16, _regular_put(), False),
    ("regular.pop", 0x84004c16, 0x84004cca, _regular_pop(), True),
    ("secondary.put", 0x84004d0e, 0x84004d80, _secondary_put(), False),
    _SECONDARY_POP_LISTING,
)


def _check_secondary_pop(code, label):
    """Require both s15 replacements; all other bytes must still match s7."""
    name, pc, end, body, _ = _SECONDARY_POP_LISTING
    _need(len(body) == end - pc, f"Bad listing template length: {name}")
    local = _slice(code, pc, end - pc)
    last = 0
    outside = f"{label} {name} differs from native listing outside s15 spans"
    for site, _, before, after, target in _SECONDARY_HOOKS:
        old, new = bytes.fromhex(before), bytes.fromhex(after)
        start, stop = site - pc, site - pc + len(new)
        _need(last <= start < stop <= len(body) and len(old) == len(new), "Bad s15 span")
        _need(body[start:stop] == old, f"s15 original at {site:#x} differs from s7")
        delta = target - site
        _need(delta % 2 == 0 and -(1 << 20) <= delta < 1 << 20, "Bad s15 no-link destination")
        pad = b"\x01\x00" if site == pc else b""  # c.nop only at entry
        _need(new == _words(_j(site, target, Z)) + pad, f"Bad s15 no-link encoding at {site:#x}")
        _need(local[start:stop] == new, f"{label} {name} replacement at {site:#x} differs from s15")
        _need(local[last:start] == body[last:start], outside)
        last = stop
    _need(local[last:] == body[last:], outside)


def _matched_listings(parent, *, redirected_secondary=False):
    names = set()
    for name, pc, end, body, ret in _LISTINGS:
        if name == "secondary.pop" and redirected_secondary:
            _check_secondary_pop(parent, "Parent")
            continue  # unchanged portions do not make this an original path
        _need(len(body) == end - pc, f"Bad listing template length: {name}")
        match = _slice(parent, pc, len(body)) == body
        if match and ret:
            match = _slice(parent, end, 2) == b"\x82\x80" or _slice(parent, end, 4) == b"\x67\x80\x00\x00"
        if match:
            names.add(name)
        else:
            # W25 already has a return change (s11:85); s4 is the native
            # reference, not a licence to interpret a nonmatching W25 body.
            _need(name == "regular.put", f"Parent {name} does not match the native listing")
    return (names - {"boot"}) | {"boot.secondary", "boot.regular", "boot.scratch", "boot.1d"}


def _check_hooks(parent, child):
    start, end = WINDOW
    _need(_slice(parent, start, end - start) == bytes(end - start), "Parent W26 window is not free")
    for name, pc, join, old, _, route, size in _LOOPS.values():
        _need(_slice(parent, pc, 4).hex() == old, f"Wrong original SH at {name}")
        _need(_slice(child, pc, 4) == _words(_j(pc, route)), f"Wrong no-link hook at {name}")
        tail = route + size - 4
        _need(_slice(child, tail, 4) == _words(_j(tail, join)), f"Wrong no-link rejoin at {name}")


def _report(matched, changed, checked_pair_file, *, secondary_redirect_images=(), secondary_hooks_file_checked=False):
    refs = {r.name: r.facts for r in f.REFERENCE_SITES}
    put_matched = "regular.put" in matched
    secondary_pop_matched = "secondary.pop" in matched
    _need(not (secondary_redirect_images and secondary_pop_matched), "Redirect cannot be a native pop match")
    redirects = {}
    for name, pc, join, _, n, _, _ in _LOOPS.values():
        _need((refs[name].anchor, refs[name].halfwords) == (pc, n), f"Classifier differs from s10 at {name}")
        redirects[name] = {"site": pc, "rejoin": join}
    observations = [f.Observation(f.ORIGINAL, row) for name, row in refs.items() if name in matched]
    observations.extend(f.Observation(f.SELECTED_REDIRECT) for _ in redirects)
    if not put_matched:
        observations.append(f.Observation(f.SELECTED_REDIRECT))
    if secondary_redirect_images:
        observations.append(f.Observation(f.SELECTED_REDIRECT))
    checked = f.join_code(observations)
    secondary_ops = {"reinit": "reinit.secondary", "put": "secondary.put"}
    if secondary_pop_matched:
        secondary_ops["pop"] = "secondary.pop"
    roles = {
        f.REGULAR: ("boot.regular", {"put": "regular.put", "pop": "regular.pop"}),
        f.SECONDARY: ("boot.secondary", secondary_ops),
        f.W20: ("w20.startup", {}),
    }
    families = {}
    for join in checked.families:
        initial, operations = roles[join.family]
        boot = refs[initial]
        others = {k: refs[v] for k, v in operations.items()}
        families[join.family] = dict(
            slot=boot.slot, selector=boot.getter[1], initial_halfwords=boot.halfwords, cursors=list(boot.cursors),
            public={"init": boot.entry, **{k: v.entry for k, v in others.items()}},
            descriptors={k: v.sync[0][1] for k, v in others.items() if k in ("put", "pop")},
            listed_wrap_operand=others["pop"].wrap_operand if "pop" in others else None,
            basis="s8-source-only" if join.family == f.W20 else "native-listings",
            parent_matches=list(join.matched),
        )
        if "reinit" in others:
            families[join.family]["reinit_halfwords"] = others["reinit"].halfwords
    report = dict(
        mode="static_CODE_only", parent_code=PARENT_SHA256, child_code=CHILD_SHA256,
        pair="s10", pair_file_checked=checked_pair_file, different_code_bytes=changed,
        families=families, quarantined_child_hooks=redirects,
        regular_put=dict(w25_bytes_retained=True, status="local_listing_match" if put_matched else "quarantined"),
        unresolved=["runtime_capacity", "live_configuration", "alias", "physical_ring"],
    )
    if secondary_redirect_images:
        native_pop = refs["secondary.pop"]
        report["secondary_hooks_file_checked"] = secondary_hooks_file_checked
        report["secondary_pop"] = dict(
            status="redirected", path=f.SELECTED_REDIRECT, disposition="quarantined",
            checked_images=list(secondary_redirect_images), remainder_matches_native_listing=True,
            **_approved_secondary_hooks(),
            native_reference=dict(
                scope="historical_listing_only", source="s7:37-89", entry=native_pop.entry,
                slot=native_pop.slot, cursors=list(native_pop.cursors), descriptor=native_pop.sync[0][1],
                wrap_operand=native_pop.wrap_operand,
            ),
        )
        if "selected" in secondary_redirect_images:
            report["selected_code"] = SELECTED_SHA256
    return report


def verify_images(parent: bytes, child: bytes, *, pair: dict | None = None,
                  secondary_hooks: dict | None = None, selected: bytes | None = None) -> dict:
    """Verify the fixed W25/W26 raw CODEs and optionally the separate s11 export.

    The optional selected snapshot has its own pin and only receives the local
    secondary-pop check. It is not a substitute for either build CODE.
    """
    if pair is not None:
        _check_pair(pair)
    if secondary_hooks is not None:
        _check_secondary_hooks_record(secondary_hooks)
    _need(type(parent) is bytes and type(child) is bytes and
          WINDOW[1] - CODE_BASE <= len(parent) == len(child) <= MAX_CODE_BYTES,
          "Expected two equal, bounded raw CODE images")
    _need(_sha(parent) == PARENT_SHA256, "Wrong W26_PARENT_CODE raw pin (expected W25)")
    _need(_sha(child) == CHILD_SHA256, "Wrong W26_CHILD_CODE raw pin (expected W26)")
    matched = _matched_listings(parent, redirected_secondary=True)
    _check_secondary_pop(child, "Child")
    checked = ("parent", "child")
    if selected is not None:
        _need(type(selected) is bytes and _SECONDARY_POP_LISTING[2] - CODE_BASE <= len(selected) <= MAX_CODE_BYTES,
              "Expected a bounded W26_SELECTED_CODE image")
        _need(_sha(selected) == SELECTED_SHA256, "Wrong W26_SELECTED_CODE snapshot pin (s10)")
        _check_secondary_pop(selected, "Selected export")
        checked += ("selected",)
    changed = _check_delta(parent, child, _SECTIONS.values(), DIFFERENT_BYTES)
    _check_hooks(parent, child)
    return _report(matched, changed, pair is not None,
                   secondary_redirect_images=checked, secondary_hooks_file_checked=secondary_hooks is not None)


def _read_regular(path, limit, label):
    try:
        # Refuse non-files before opening; use a nonblocking open and check
        # the opened inode again before reading. No mappings or device reads.
        initial = Path(path).stat()
        _need(stat.S_ISREG(initial.st_mode) and 0 < initial.st_size <= limit, f"{label} is not a bounded regular file")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as stream:
            opened = os.fstat(stream.fileno())
            _need(stat.S_ISREG(opened.st_mode) and os.path.samestat(initial, opened) and
                  initial.st_size == opened.st_size, f"{label} changed before read")
            data = stream.read(opened.st_size + 1)
        _need(len(data) == initial.st_size, f"{label} changed length during read")
        return data
    except OSError as exc:
        raise ValueError(f"Cannot read {label} as a local regular file") from exc


def _unique(pairs):
    result = {}
    for k, v in pairs:
        _need(k not in result, "Duplicate JSON key")
        result[k] = v
    return result


def _load_json(path, limit, label):
    try:
        record = json.loads(_read_regular(path, limit, label).decode("utf-8"), object_pairs_hook=_unique)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"Malformed {label}") from exc
    _need(type(record) is dict, f"{label} must contain an object")
    return record


def _load_pair(path):
    return _load_json(path, MAX_PAIR_BYTES, "PAIR.json")


def _env_path(key):
    text = os.environ.get(key)
    _need(text is not None and 0 < len(text) <= 4096, f"Set {key} to a bounded local path")
    return Path(text)


def actual_inputs() -> dict:
    """Return a JSON summary from explicit host CODE paths. No I/O on import.

    W26_HERE (checkpoint directory) or W26_ROOT (checkout root) supplies the
    s10 and s15 records for comparison; otherwise use their embedded projections.
    W26_SELECTED_CODE, if set, is a separately pinned historical snapshot.
    """
    parent = _env_path("W26_PARENT_CODE")
    child = _env_path("W26_CHILD_CODE")
    checkpoint = record = hooks = selected = None
    if "W26_HERE" in os.environ:
        checkpoint = _env_path("W26_HERE")
    elif "W26_ROOT" in os.environ:
        checkpoint = _env_path("W26_ROOT") / "research/checkpoints/2026-12-05-npu-pool-init"
    if checkpoint is not None:
        record = _load_pair(checkpoint / "PAIR.json")
        hooks = _load_json(checkpoint / "SECONDARY_HOOKS.json", MAX_SECONDARY_HOOKS_BYTES, "SECONDARY_HOOKS.json")
    if "W26_SELECTED_CODE" in os.environ:
        selected = _read_regular(_env_path("W26_SELECTED_CODE"), MAX_CODE_BYTES, "W26_SELECTED_CODE")
    return verify_images(_read_regular(parent, MAX_CODE_BYTES, "W26_PARENT_CODE"),
                         _read_regular(child, MAX_CODE_BYTES, "W26_CHILD_CODE"),
                         pair=record, secondary_hooks=hooks, selected=selected)


if __name__ == "__main__":
    try:
        print(json.dumps(actual_inputs(), sort_keys=True, separators=(",", ":")))
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
