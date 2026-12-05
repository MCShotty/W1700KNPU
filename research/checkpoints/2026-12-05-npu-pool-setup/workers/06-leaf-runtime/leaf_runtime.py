#!/usr/bin/env python3
"""Bounded RV32 leaf replay and evidence comparison. Local files only."""

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
import stat
import struct
import sys


CODE_BASE = 0x84000000
ENTRY, RET, LEAF_END = 0x84004CCC, 0x84004D0C, 0x84004D0E
INLINE = (0x84004E76, 0x84004F4A)
WINDOW = (0x8405B000, 0x8405B800)
SITES = (ENTRY, 0x84004E78, 0x84004ECA, 0x84004EE4, 0x84004EEE, 0x84004F34)
W27_SHA256 = "6114c8d663a9a7269f5bbbb4b0b4ab2b8bba568954669105448c647bf3041f71"
WORDS = ((0x3E901B9C, 28), (0x3E901BA0, 0), (0x3E901BA8, 29), (0x3E901BAC, 0),
         (0x3E901BB8, 19), (0x3E901BBC, 0), (0x3E901BC4, 20), (0x3E901BC8, 0))
NATIVE_PCS = (0x84004CDE, 0x84004CE0, 0x84004CEE, 0x84004CF0,
              0x84004CFE, 0x84004D00, 0x84004D06, 0x84004D08)
SRAM_BASE, DEFAULT_SRAM_BYTES = 0x3E900000, 25728  # s3 observed software span, not a bank size
GUARDS = ((WORDS[0][0] - 16, 16), (WORDS[-1][0] + 4, 16))
DEFAULT_FILLS = (0xA5, 0x5A)
CALLER, LINK = 0x83FFF000, 0x83FFF004
STACK_BASE, STACK_TOP = 0x83FFD000, 0x83FFE000
SP = STACK_TOP - 16
MAX_STEPS, MAX_FILE, MAX_SRAM = 1024, 16 << 20, 4 << 20
MASK = 0xFFFFFFFF
SCHEMA = "w28-standalone-leaf-replay/v1"
ROUTE, DESCRIPTORS = "w28_stand_route", "w28_descriptors"
SYMBOLS = (ROUTE, DESCRIPTORS, "w28_pointer", "w28_clear_small", "w28_finish") + tuple(
    "w28_" + s + "_route" for s in ("boot", "small_ptr", "small_clear", "regular_ptr", "finish")
)


class LeafError(ValueError):
    pass


def _need(ok, why):
    if not ok:
        raise LeafError(why)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _sx(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def _jal_offset(w):
    return _sx(((w >> 31) << 20) | (w & 0xFF000) | (((w >> 20) & 1) << 11)
               | (((w >> 21) & 0x3FF) << 1), 21)


def _guest_code():
    d = ENTRY - CALLER
    call = (((d >> 20) & 1) << 31) | ((d & 0x7FE) << 20) | ((d & 0x800) << 9)
    call |= (d & 0xFF000) | 0xEF  # jal ra,ENTRY
    return struct.pack("<II", call, 0x00128293)  # landing: addi t0,t0,1


GUEST = _guest_code()


@dataclass(frozen=True)
class Inputs:
    parent: bytes
    child: bytes
    elf: bytes
    selected: bytes | None = None


@dataclass(frozen=True)
class Span:
    lo: int
    hi: int

    def has(self, pc, n=2):
        return self.lo <= pc and pc + n <= self.hi

    def pair(self):
        return [self.lo, self.hi]


def _slice(blob, off, size, what):
    _need(0 <= off <= len(blob) and 0 <= size <= len(blob) - off, f"truncated {what}")
    return blob[off:off + size]


def _elf_spans(elf, child):
    # Flat CODE is mapped at CODE_BASE. ELF is used for linked symbol VAs and
    # file-backed executable section bytes, not loaded or relocated by this tool.
    header = struct.Struct("<16sHHIIIIIHHHHHH")
    _need(len(elf) >= header.size, "truncated ELF header")
    ident, kind, machine, version, _, _, shoff, _, ehsize, _, _, entsize, count, _ = header.unpack_from(elf)
    _need(ident[:7] == b"\x7fELF\x01\x01\x01" and (kind, machine, version) == (2, 243, 1),
          "need a linked little-endian ELF32 RISC-V executable")
    _need(ehsize == 52 and entsize == 40 and 0 < count <= 4096 and shoff >= ehsize,
          "unsupported ELF section table")
    sections = list(struct.iter_unpack("<10I", _slice(elf, shoff, count * entsize, "section table")))
    known = {name.encode("ascii"): name for name in SYMBOLS}
    symbols = {}
    for sec in sections:
        if sec[1] != 2:  # SHT_SYMTAB
            continue
        _, _, _, _, off, size, strindex, _, _, sym_width = sec
        _need(sym_width == 16 and size % 16 == 0 and strindex < len(sections)
              and sections[strindex][1] == 3, "invalid ELF symbol/string table")
        strings = _slice(elf, *sections[strindex][4:6], "string table")
        for name_off, va, nbytes, info, _, index in struct.iter_unpack(
                "<IIIBBH", _slice(elf, off, size, "symbol table")):
            if not 0 < index < len(sections):
                continue  # undefined/special symbol, never a text extent
            end = strings.find(b"\0", name_off, name_off + 40)
            name = known.get(strings[name_off:end]) if end >= 0 else None
            if name:
                _need(name not in symbols, f"ambiguous ELF symbol {name}")
                symbols[name] = (va, nbytes, info & 15, index)

    spans = []
    for name in (ROUTE, DESCRIPTORS):
        _need(name in symbols, f"missing linked ELF symbol {name}")
        lo, size, typ, index = symbols[name]
        _, sec_kind, flags, base, fileoff, nbytes, *_ = sections[index]
        _need(sec_kind == 1 and flags & 6 == 6, f"{name} is not in allocated file-backed text")
        _need(typ == 2 if name == DESCRIPTORS else typ in (0, 2), f"wrong ELF type for {name}")
        next_known = [va for va, _, _, i in symbols.values() if i == index and va > lo]
        if size:
            hi = lo + size
        else:
            _need(name == ROUTE, f"compiled {name} must have positive st_size")
            hi = min([base + nbytes] + next_known)
        _need(WINDOW[0] <= lo < hi <= WINDOW[1] and base <= lo < hi <= base + nbytes
              and not (lo | hi) & 1, f"bad linked extent for {name}")
        _need(not any(lo <= va < hi for other, (va, _, _, _) in symbols.items() if other != name),
              f"{name} overlaps another W28 entry")
        text = _slice(elf, fileoff + lo - base, hi - lo, name + " ELF text")
        _need(text == child[lo - CODE_BASE:hi - CODE_BASE], f"ELF/CODE bytes disagree for {name}")
        spans.append(Span(lo, hi))
    return tuple(spans)


def _layout(inputs, pinned):
    for data in (inputs.parent, inputs.child, inputs.elf):
        _need(type(data) is bytes and 0 < len(data) <= MAX_FILE, "expected bounded CODE and ELF bytes")
    if pinned:
        _need(_sha(inputs.parent) == W27_SHA256, "parent CODE does not match the W27 direct parent (s1)")
    p, c = inputs.parent, inputs.child
    _need(len(p) == len(c) and len(c) >= WINDOW[1] - CODE_BASE, "wrong flat CODE lengths")
    if inputs.selected is not None:
        _need(type(inputs.selected) is bytes and inputs.selected == c, "selected CODE is not child CODE")
    pos = 0
    for lo, hi in [(a, a + 4) for a in SITES] + [WINDOW]:
        _need(p[pos:lo - CODE_BASE] == c[pos:lo - CODE_BASE], "CODE difference outside W28 slots/window")
        pos = hi - CODE_BASE
    _need(p[pos:] == c[pos:], "CODE difference after W28 window")
    _need(p[RET - CODE_BASE:LEAF_END - CODE_BASE] == b"\x82\x80", "missing preserved native c.jr ra")
    route, desc = _elf_spans(inputs.elf, c)
    entry_insn, = struct.unpack_from("<I", c, ENTRY - CODE_BASE)
    _need(entry_insn & 0xFFF == 0x06F and (ENTRY + _jal_offset(entry_insn)) & MASK == route.lo,
          "public site is not JAL x0 to linked standalone route")
    return route, desc


@dataclass(frozen=True)
class Effect:
    next_pc: int
    rd: int = 0
    value: int = 0
    store: tuple[int, int, int] | None = None
    jump: bool = False


def _decode(w, n, pc, r, read):
    """Return proposed effects only. In particular, never perform a store here."""
    following = pc + n

    def put(d, value):
        return Effect(following, d, value & MASK)

    def jump(target, d=0):
        return Effect(target & MASK, d, following, jump=True)

    def load(d, address, width, signed=False):
        v = read(address & MASK, width)
        return put(d, _sx(v, 8 * width) if signed else v)

    def store(address, width, v):
        return Effect(following, store=(address & MASK, width, v & ((1 << (8 * width)) - 1)))

    if n == 4:
        op, d, f = w & 127, (w >> 7) & 31, (w >> 12) & 7
        a, b = r[(w >> 15) & 31], r[(w >> 20) & 31]
        top, imm, shift = w >> 25, _sx(w >> 20, 12), (w >> 20) & 31
        if op == 0x37:
            return put(d, w & 0xFFFFF000)
        if op == 0x17:
            return put(d, pc + (w & 0xFFFFF000))
        if op == 0x6F:
            return jump(pc + _jal_offset(w), d)
        if op == 0x67 and f == 0:
            return jump((a + imm) & ~1, d)
        if op == 0x63 and f not in (2, 3):
            off = _sx(((w >> 31) << 12) | (((w >> 7) & 1) << 11)
                      | (((w >> 25) & 63) << 5) | (((w >> 8) & 15) << 1), 13)
            sa, sb = _sx(a, 32), _sx(b, 32)
            take = (a == b, a != b, False, False, sa < sb, sa >= sb, a < b, a >= b)[f]
            return Effect((pc + off) & MASK if take else following)
        if op == 0x03 and f in (0, 1, 2, 4, 5):
            return load(d, a + imm, 1 << (f & 3), f < 2)
        if op == 0x23 and f <= 2:
            return store(a + _sx((top << 5) | d, 12), 1 << f, b)
        if op == 0x13:
            if f == 1 and top == 0:
                return put(d, a << shift)
            if f == 5 and top in (0, 32):
                return put(d, (_sx(a, 32) if top else a) >> shift)
            if f not in (1, 5):
                return put(d, (a + imm, 0, _sx(a, 32) < imm, a < (imm & MASK),
                               a ^ imm, 0, a | imm, a & imm)[f])
        if op == 0x33:
            if top == 0:
                return put(d, (a + b, a << (b & 31), _sx(a, 32) < _sx(b, 32),
                               a < b, a ^ b, a >> (b & 31), a | b, a & b)[f])
            if top == 32 and f in (0, 5):
                return put(d, a - b if f == 0 else _sx(a, 32) >> (b & 31))
    else:
        q, f = w & 3, w >> 13
        d, s = (w >> 7) & 31, (w >> 2) & 31
        p, t = 8 + (d & 7), 8 + (s & 7)
        high = (w >> 12) & 1
        imm = _sx((high << 5) | s, 6)
        if q == 0:
            if f == 0:  # c.addi4spn
                off = (((w >> 7) & 15) << 6) | (((w >> 11) & 3) << 4)
                off |= (((w >> 6) & 1) << 2) | (((w >> 5) & 1) << 3)
                if off:
                    return put(t, r[2] + off)
            if f in (2, 6):  # c.lw / c.sw
                off = (((w >> 10) & 7) << 3) | (((w >> 6) & 1) << 2) | (((w >> 5) & 1) << 6)
                return load(t, r[p] + off, 4) if f == 2 else store(r[p] + off, 4, r[t])
        if q == 1:
            if f == 0:
                return put(d, r[d] + imm)  # c.addi (including c.nop)
            if f == 2:
                return put(d, imm)  # c.li
            if f == 3 and d == 2:
                off = (high << 9) | (((w >> 3) & 3) << 7) | (((w >> 5) & 1) << 6)
                off |= (((w >> 2) & 1) << 5) | (((w >> 6) & 1) << 4)
                if off:
                    return put(2, r[2] + _sx(off, 10))
            if f == 3 and d not in (0, 2) and imm:
                return put(d, imm << 12)
            if f in (1, 5):  # c.jal / c.j
                off = (high << 11) | (((w >> 11) & 1) << 4) | (((w >> 9) & 3) << 8)
                off |= (((w >> 8) & 1) << 10) | (((w >> 7) & 1) << 6) | (((w >> 6) & 1) << 7)
                off |= (((w >> 3) & 7) << 1) | (((w >> 2) & 1) << 5)
                return jump(pc + _sx(off, 12), int(f == 1))
            if f == 4:
                mode = (w >> 10) & 3
                if mode in (0, 1) and not high:
                    return put(p, (r[p] if mode == 0 else _sx(r[p], 32)) >> s)
                if mode == 2:
                    return put(p, r[p] & imm)
                if mode == 3 and not high:
                    a, b = r[p], r[t]
                    return put(p, (a - b, a ^ b, a | b, a & b)[(w >> 5) & 3])
            if f in (6, 7):  # c.beqz / c.bnez
                off = (high << 8) | (((w >> 10) & 3) << 3) | (((w >> 5) & 3) << 6)
                off |= (((w >> 3) & 3) << 1) | (((w >> 2) & 1) << 5)
                take = (r[p] == 0) == (f == 6)
                return Effect((pc + _sx(off, 9)) & MASK if take else following)
        if q == 2:
            if f == 0 and not high:
                return put(d, r[d] << s)
            if f == 2 and d:  # c.lwsp
                off = (high << 5) | (((w >> 4) & 7) << 2) | (((w >> 2) & 3) << 6)
                return load(d, r[2] + off, 4)
            if f == 4 and d:
                if not s:  # c.jr / c.jalr, not c.ebreak
                    return jump(r[d] & ~1, high)
                return put(d, (r[d] if high else 0) + r[s])  # c.add / c.mv
            if f == 6:  # c.swsp
                off = (((w >> 9) & 15) << 2) | (((w >> 7) & 3) << 6)
                return store(r[2] + off, 4, r[s])
    raise LeafError(f"unsupported instruction 0x{w:x} at 0x{pc:08x}")


def _photo(sram):
    return {
        "sha256": _sha(sram),
        "guards": [sram[a - SRAM_BASE:a - SRAM_BASE + n].hex() for a, n in GUARDS],
        "words": [struct.unpack_from("<I", sram, a - SRAM_BASE)[0] for a, _ in WORDS],
    }


def _point(pc, regs, retired, trace):
    return {"pc": pc, "gpr": regs.copy(), "retired": retired, "retired_sha256": trace.hexdigest()}


def _run(code, spans, sram_bytes, fill, cut):
    child = spans is not None
    ranges = {"caller": Span(CALLER, LINK), "landing": Span(LINK, LINK + 4),
              "native": Span(ENTRY, RET), "site": Span(ENTRY, ENTRY + 4), "ret": Span(RET, LEAF_END)}
    if child:
        ranges["route"], ranges["descriptors"] = spans
    sram = bytearray([fill]) * sram_bytes
    stack = bytearray([0xC3]) * (STACK_TOP - STACK_BASE)
    before = _photo(sram)

    def locate(addr, width):
        _need(addr % width == 0, f"unaligned access at 0x{addr:08x}")
        if SRAM_BASE <= addr and addr + width <= SRAM_BASE + sram_bytes:
            return sram, addr - SRAM_BASE
        if STACK_BASE + 16 <= addr and addr + width <= SP:
            return stack, addr - STACK_BASE
        raise LeafError(f"access outside private data/scratch at 0x{addr:08x}")

    def read(addr, width):
        bank, off = locate(addr, width)
        return int.from_bytes(bank[off:off + width], "little")

    regs = [0] + [0x17000000 + i * 0x01010101 for i in range(1, 32)]
    regs[2] = SP
    pc, phase, retired = CALLER, "caller", 0
    trace = hashlib.sha256()
    stores, marks = [], []
    entry = rejoin = resumed = pending = inner_call = inner_return = None
    for _ in range(MAX_STEPS):
        old_phase = phase
        span = ranges[phase]
        _need(pc % 2 == 0 and span.has(pc), f"fetch outside {phase} at 0x{pc:08x}")
        in_guest = phase in ("caller", "landing")
        text, pos = (GUEST, pc - CALLER) if in_guest else (code, pc - CODE_BASE)
        w, = struct.unpack_from("<H", text, pos)
        n = 2 if w & 3 != 3 else 4
        _need(span.has(pc, n) and w & 31 != 31, f"instruction crosses/extends {phase} at 0x{pc:08x}")
        if n == 4:
            w, = struct.unpack_from("<I", text, pos)
        effect = _decode(w, n, pc, regs, read)
        if effect.store is not None:
            addr, width, value = effect.store
            bank, off = locate(addr, width)
            if bank is sram:
                i = len(stores)
                _need(i < len(WORDS) and width == 4 and (addr, value) == WORDS[i],
                      f"unexpected SRAM store #{i} at 0x{pc:08x}: width/address/value")
                if child:
                    _need(phase == "descriptors" and spans[1].has(pc, n), "SRAM store outside compiled descriptors")
                else:
                    _need(phase == "native" and pc == NATIVE_PCS[i], "wrong historical native store PC")
                event = {"pc": pc, "address": addr, "width": width, "value": value, "insn_bytes": n}
                if i == cut:
                    pending = event
                    break  # no memory write, GPR update, retired instruction, or PC advance
                if cut is None:
                    marks.append(_point(pc, regs, retired, trace))
                stores.append(event)
            bank[off:off + width] = value.to_bytes(width, "little")

        dest = effect.next_pc
        if phase == "caller":
            _need(effect.jump and (dest, effect.rd, effect.value) == (ENTRY, 1, LINK), "bad guest call/link")
            phase = "site" if child else "native"
        elif phase == "native":
            _need(dest == pc + n <= RET, "native leaf must fall through to its ret")
            if dest == RET:
                phase = "ret"
        elif phase == "site":
            _need(effect.jump and effect.rd == 0 and dest == spans[0].lo, "wrong public dispatch")
            phase = "route"
        elif phase == "route" and not span.has(dest):
            if dest == spans[1].lo:
                _need(inner_call is None and effect.jump and effect.rd == 1 and effect.value == pc + n
                      and span.has(effect.value), "missing/invalid guest link into compiled descriptors")
                inner_call = {"from": pc, "to": dest, "link": effect.value}
                phase = "descriptors"
            else:
                _need(dest == RET and effect.jump and effect.rd == 0 and inner_return is not None,
                      f"standalone route cannot transfer to 0x{dest:08x}")
                phase = "ret"
        elif phase == "descriptors" and not span.has(dest):
            _need((n, w) in ((2, 0x8082), (4, 0x00008067)) and dest == inner_call["link"],
                  "compiled descriptors did not return to the adapter's actual link")
            inner_return = {"from": pc, "to": dest}
            phase = "route"
        elif phase == "ret":
            _need((n, w, dest, regs[1], regs[2]) == (2, 0x8082, LINK, LINK, SP)
                  and len(stores) == len(WORDS), "native ret did not return to the original guest caller")
            rejoin = {"pc": pc, "gpr": regs.copy()}
            phase = "landing"
        elif phase == "landing":
            resumed = {"pc": pc, "ra": regs[1], "sp": regs[2]}
        if effect.rd:
            regs[effect.rd] = effect.value
        trace.update(struct.pack("<IBI", pc, n, w))
        retired += 1
        pc = dest
        if old_phase == "caller":
            entry = {"pc": pc, "gpr": regs.copy()}
        if old_phase == "landing":
            break  # caller continuation has actually retired
    else:
        raise LeafError("leaf exceeded the instruction budget")

    if cut is None:
        _need(resumed is not None and pc == LINK + 4, "no retired guest continuation")
    else:
        _need(pending is not None and len(stores) == cut and rejoin is None and resumed is None,
              "did not stop immediately before the requested store")
    expected = bytearray([fill]) * sram_bytes
    for addr, value in WORDS[:len(stores)]:
        struct.pack_into("<I", expected, addr - SRAM_BASE, value)
    _need(sram == expected, "full SRAM differs from the independent prefix oracle")
    after = _photo(sram)
    _need(before["guards"] == after["guards"], "SRAM guard changed")
    return ({"cut_before": cut, "before": before, "after": after, "entry": entry,
             "descriptor_call": inner_call, "descriptor_return": inner_return,
             "native_rejoin": rejoin, "caller_resumed": resumed, "stores": stores, "pending": pending,
             "end": _point(pc, regs, retired, trace)}, marks)


def _cohort(code, spans, size, fill):
    full, marks = _run(code, spans, size, fill, None)
    cuts = []
    for i in range(len(WORDS)):
        run, _ = _run(code, spans, size, fill, i)
        _need(run["before"] == full["before"] and run["end"] == marks[i]
              and run["stores"] == full["stores"][:i] and run["pending"] == full["stores"][i],
              f"cut #{i} is not the full run's pre-store state")
        cuts.append(run)
    return {"full": full, "cuts": cuts}


def _record(inputs, sram_bytes=DEFAULT_SRAM_BYTES, fills=DEFAULT_FILLS, *, pinned=True):
    _need(type(sram_bytes) is int and DEFAULT_SRAM_BYTES <= sram_bytes <= MAX_SRAM and sram_bytes % 4 == 0,
          "SRAM bytes must be word-aligned and cover the observed span (maximum 4 MiB)")
    fills = tuple(fills)
    _need(2 <= len(fills) <= 8 and all(type(x) is int and 1 <= x <= 255 for x in fills)
          and len(set(fills)) == len(fills), "use two to eight distinct nonzero fill bytes")
    spans = _layout(inputs, pinned)
    cases = []
    for fill in fills:
        native = _cohort(inputs.parent, None, sram_bytes, fill)
        child = _cohort(inputs.child, spans, sram_bytes, fill)
        n, c = native["full"], child["full"]
        expected_regs = n["entry"]["gpr"].copy()
        expected_regs[11:16] = [28, 29, 19, 20, 0x3E901BC4]  # s2's a1-a5 clobbers
        _need(c["entry"] == n["entry"] and expected_regs == n["native_rejoin"]["gpr"]
              and c["native_rejoin"] == n["native_rejoin"] and c["end"]["gpr"] == n["end"]["gpr"],
              "native rejoin register disagreement (including incoming a0, ra and sp)")
        _need(n["before"] == c["before"] and n["after"] == c["after"]
              and all(a["after"] == b["after"] for a, b in zip(native["cuts"], child["cuts"])),
              "native/compiled full or prefix SRAM mismatch")
        cases.append({"fill": fill, "native": native, "compiled": child})
    return {"schema": SCHEMA, "mode": "local-w28" if pinned else "synthetic-test",
            "scope": "fresh-idle-private-sram/standalone-public-leaf",
            "inputs": {"parent_sha256": _sha(inputs.parent), "child_sha256": _sha(inputs.child),
                       "elf_sha256": _sha(inputs.elf), "selected_sha256": _sha(inputs.selected)
                       if inputs.selected is not None else None},
            "layout": {"code_base": CODE_BASE, "sram_base": SRAM_BASE, "sram_bytes": sram_bytes,
                       "guards": [list(g) for g in GUARDS], "caller": CALLER, "guest_link": LINK,
                       "public_entry": ENTRY, "native_ret": RET, "excluded_inline": list(INLINE),
                       ROUTE: spans[0].pair(), DESCRIPTORS: spans[1].pair()},
            "cases": cases}


def qualify(inputs, sram_bytes=DEFAULT_SRAM_BYTES, fills=DEFAULT_FILLS):
    """Actual local-input qualification. Never falls back to synthetic code."""
    return _record(inputs, sram_bytes, fills)


def _compare(got, expected, path="$"):
    _need(type(got) is type(expected), f"evidence type mismatch at {path}")
    if isinstance(expected, dict):
        _need(got.keys() == expected.keys(), f"evidence fields mismatch at {path}")
        for key in expected:
            _compare(got[key], expected[key], f"{path}.{key}")
    elif isinstance(expected, list):
        _need(len(got) == len(expected), f"evidence length mismatch at {path}")
        for i, (a, b) in enumerate(zip(got, expected)):
            _compare(a, b, f"{path}[{i}]")
    else:
        _need(got == expected, f"evidence value mismatch at {path}")


def verify_evidence(evidence, inputs, sram_bytes=DEFAULT_SRAM_BYTES, fills=DEFAULT_FILLS):
    """Replay actual inputs and compare the entire supplied JSON object, including types."""
    _compare(evidence, qualify(inputs, sram_bytes, fills))


def _file(path, limit):
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as f:
        st = os.fstat(f.fileno())
        _need(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= limit, "expected a bounded local regular file")
        data = f.read(st.st_size + 1)
        _need(len(data) == st.st_size, "input length changed while reading")
        return data


def _parse_evidence(data):
    def unique(pairs):
        out = {}
        for key, value in pairs:
            _need(key not in out, "duplicate evidence JSON key")
            out[key] = value
        return out

    def bad_constant(_):
        raise LeafError("non-finite evidence JSON number")

    return json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=bad_constant)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("record", "verify"))
    parser.add_argument("evidence", nargs="?", help="report path for verify; record writes JSON to stdout")
    parser.add_argument("--parent-code", help="local file; defaults to W28_PARENT_CODE")
    parser.add_argument("--child-code", help="local file; defaults to W28_CHILD_CODE")
    parser.add_argument("--elf", help="local file; defaults to W28_ELF")
    parser.add_argument("--selected-code", help="optional local file; defaults to W28_SELECTED_CODE")
    parser.add_argument("--sram-bytes", type=lambda x: int(x, 0), default=DEFAULT_SRAM_BYTES)
    parser.add_argument("--fill", type=lambda x: int(x, 0), action="append", help="repeat for a non-default suite")
    args = parser.parse_args(argv)
    if bool(args.evidence) != (args.operation == "verify"):
        parser.error("verify requires a report path; record takes no report path")
    try:
        parent = args.parent_code or os.environ.get("W28_PARENT_CODE")
        child = args.child_code or os.environ.get("W28_CHILD_CODE")
        elf = args.elf or os.environ.get("W28_ELF")
        selected = args.selected_code or os.environ.get("W28_SELECTED_CODE")
        _need(parent and child and elf, "actual inputs required: W28_PARENT_CODE, W28_CHILD_CODE, W28_ELF")
        inputs = Inputs(_file(parent, MAX_FILE), _file(child, MAX_FILE), _file(elf, MAX_FILE),
                        _file(selected, MAX_FILE) if selected else None)
        fills = args.fill if args.fill is not None else DEFAULT_FILLS
        if args.operation == "record":
            print(json.dumps(qualify(inputs, args.sram_bytes, fills), indent=2, sort_keys=True))
        else:
            evidence = _parse_evidence(_file(args.evidence, 4 << 20))
            verify_evidence(evidence, inputs, args.sram_bytes, fills)
            print("verified: W28 standalone public leaf replay (private CPU/SRAM only)")
    except (OSError, ValueError, RecursionError) as error:
        print(f"leaf-runtime: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
