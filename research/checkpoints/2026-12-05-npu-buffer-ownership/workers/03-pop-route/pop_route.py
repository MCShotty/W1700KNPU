"""Offline byte/route verifier for the W20 -> W22 startup-only ID pop selection.

The real entry points have no pin overrides. No build, disassembler, emulator,
loader, or production checker is used. Reports contain only metadata.
"""

from collections import deque
from dataclasses import dataclass
from hashlib import sha256
import json
from struct import Struct, unpack_from

BASE, CODE_SIZE, DATA_SIZE = 0x84000000, 1099244, 25728  # s4
DIGEST_LO, DIGEST_HI = 25664, 25696
SETUP, SETUP_SIZE = 0x84055B46, 416  # s2 / s4, w19_rx_setup_9fc8
SITE, CALL, RETURN = 0x84055BF2, 0x84055C32, 0x84055C34  # s1 / s8
PAGE_SIZE, BODY_PAGE, HEADER_PAGE = 0x1000, 0x84057000, 0x84056000
BODY_SIZE = 144
S2_BASE, GETTER, LOGGER = 0x84005000, 0x84005200, 0x840048F4
NATIVE_POP, RUNTIME, RUNTIME_CALL = 0x84004C16, 0x84009DA4, 0x84009E74
GATE_CALL, GATE_ENTRY = 0x8400E37A, 0x84047000  # s4
RA, SP, S2, S9 = 1, 2, 18, 25
MASK = (1 << 32) - 1

# s2 build, s4 selected manifest, s8 build. DATA pins are raw, NOT runtime.
PARENT_CODE_SHA = "9c1b02d1576156746153e50198421a76d88f6e6bc7b424d76b41614374d5e22e"
PARENT_DATA_SHA = "8544957cbfb079b4e904a2dcfe7344cdf7f99b9fee62f0e817751752bf21adce"
PARENT_ELF_SHA = "6a511447a4e549637dd60d74647c7d9067020f0e723692ca7b5902b8aa2a7e4a"
MANIFEST_SHA = "52d0b81ef8709eec0b7b8990a659ae3c6e0495661ed256e3e5ea199e2daf1f54"
CHILD_CODE_SHA = "e9ca8ede0b929cd86617392c7fcecf0fddebf25596352abc0682759168069d54"
CHILD_DATA_SHA = "136cc1902a30ada20774778e4c531d61b9e9e6c33ab117f4ef15545da9232325"
CHILD_ELF_SHA = "0fb3a4144f98008a981c4b6b31e4d3751a63494c0badb812c6e251983bfca85d"
BODY_SHA = "c204ef9345e3593a2e0f1599274c2ca2213b23f71c4c6e3dce8e3decbce4fbf2"
TARGET_SHA = "7ff83a7821ff403e74c2b9caa8f06de1f9a5cc454b37e0425f37608cb478af86"

W20_LAYOUT = {
    ".checked_base": (0x8400B928, 38), ".checked_slots": (0x8400BAAE, 40),
    ".cold_prefix": (0x84055600, 194), ".cold_leaf": (0x84055800, 536),
    ".rx_startup": (0x84055B00, 696),
}


class VerificationError(ValueError):
    """An input did not satisfy the offline verification contract."""


def need(ok, reason):
    if not ok:
        raise VerificationError(reason)


def _pin(blob, want, label, size=None):
    need(type(blob) is bytes and (size is None or len(blob) == size), f"{label}: invalid byte input or size")
    need(sha256(blob).hexdigest() == want, f"{label}: SHA-256 mismatch")


def _slice(blob, off, size):
    need(0 <= off <= len(blob) and 0 <= size <= len(blob) - off, "out-of-bounds file span")
    return blob[off:off + size]


def _at(code, pc, size):
    return _slice(code, pc - BASE, size)


def _reservations(blob):
    """Both manifest interval lists are reservations, with no component exemptions."""
    def unique(pairs):
        d = dict(pairs)
        need(len(d) == len(pairs), "selected manifest: duplicate key")
        return d

    try:
        obj = json.loads(blob, object_pairs_hook=unique)
        lists = obj["sections"], obj["memory_layout"]["occupied"]
        spans = []
        for rows in lists:
            need(type(rows) is list, "selected manifest: missing interval list")
            for row in rows:
                lo, hi = row["start"], row["end"]
                need(type(lo) is type(hi) is int and 0 <= lo <= hi <= 1 << 32,
                     "selected manifest: invalid interval")
                if lo != hi:
                    spans.append((lo, hi))
        return tuple(spans)
    except VerificationError:
        raise
    except (ValueError, TypeError, KeyError, RecursionError):
        raise VerificationError("selected manifest: malformed JSON or layout") from None


def _vacant_page(code, spans, page):
    need(type(page) is int and page % PAGE_SIZE == 0, "body page is not page-aligned")
    end = page + PAGE_SIZE
    need(BASE <= page < end <= BASE + len(code), "body page outside raw CODE")
    for lo, hi in spans:
        need(not (lo < end and page < hi),
             f"body page {page:#x} overlaps selected manifest reservation [{lo:#x}, {hi:#x})")
    need(not any(_at(code, page, PAGE_SIZE)), f"parent body page {page:#x} is not all zero")


# The composer uses section contents at VMAs, not an ELF segment loader (s3/s4).
_EH, _SH, _SYM = Struct("<16sHHIIIIIHHHHHH"), Struct("<10I"), Struct("<IIIBBH")


class _ELF:
    def __init__(self, blob):
        self.blob = blob
        ident, typ, mach, ver, self.entry, _, off, flags, eh, _, _, sh, n, names = (
            _EH.unpack(_slice(blob, 0, _EH.size)))
        need(ident[:7] == b"\x7fELF\x01\x01\x01" and (typ, mach, ver) == (2, 243, 1)
             and not flags & ~1 and eh == _EH.size and sh == _SH.size and 0 < names < n < 0xFF00,
             "ELF: expected linked little-endian RV32 soft-float ELF with section table")
        self.rows = list(_SH.iter_unpack(_slice(blob, off, n * sh)))
        need(not any(self.rows[0]), "ELF: invalid null section")
        tab = self.strings(names)
        self.names = [self.name(tab, row[0]) for row in self.rows]

    @staticmethod
    def name(tab, off):
        need(off < len(tab), "ELF: invalid string offset")
        return tab[off:tab.index(0, off)]  # strings() verified final terminator

    def strings(self, i):
        need(0 < i < len(self.rows) and self.rows[i][1] == 3, "ELF: invalid string table")
        tab = self.contents(i)
        need(tab[:1] == tab[-1:] == b"\0", "ELF: invalid string table terminator")
        return tab

    def contents(self, i):
        row = self.rows[i]
        need(row[1] != 8, "ELF: non-file-backed section")
        return _slice(self.blob, row[4], row[5])

    def section(self, name):
        matches = [i for i, nm in enumerate(self.names) if nm == name.encode("ascii")]
        need(len(matches) == 1, f"ELF: missing or ambiguous {name}")
        return matches[0]

    def w20_setup(self, code):
        need(self.entry == W20_LAYOUT[".cold_prefix"][0], "W20 ELF: entry mismatch")
        alloc = {i for i, row in enumerate(self.rows) if row[2] & 2 and row[5]}
        need(alloc == {self.section(nm) for nm in W20_LAYOUT}, "W20 ELF: allocated section inventory")
        for nm, (addr, size) in W20_LAYOUT.items():
            i = self.section(nm)
            row = self.rows[i]
            need((row[1], row[2], row[3], row[5]) == (1, 6, addr, size), f"W20 ELF: {nm} layout")
            need(self.contents(i) == _at(code, addr, size), f"W20 RAW/ELF mismatch: {nm}")
        i = self.section(".symtab")
        row = self.rows[i]
        need(row[1] == 2 and row[9] == _SYM.size and row[5] % _SYM.size == 0, "W20 ELF: bad symtab")
        tab = self.strings(row[6])
        setup = [s[1:] for s in _SYM.iter_unpack(self.contents(i))
                 if self.name(tab, s[0]) == b"w19_rx_setup_9fc8"]
        need(len(setup) == 1, "W20 ELF: missing or ambiguous setup symbol")
        addr, size, info, _, sec = setup[0]
        need((addr, size, info & 15, sec) == (SETUP, SETUP_SIZE, 2, self.section(".rx_startup")),
             "W20 ELF: wrong setup function extent")
        return addr, size


def _sx(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


@dataclass(frozen=True)
class _Insn:
    size: int
    op: str
    rd: int = 0
    rs1: int = 0
    rs2: int = 0
    imm: int = 0


def _decode(buf, off):
    """RV32I/M/C parcels needed here. Opaque ALU/memory ops still kill rd."""
    h, = unpack_from("<H", _slice(buf, off, 2))
    q, f = h & 3, h >> 13
    if q != 3:
        r, t = (h >> 7) & 31, (h >> 2) & 31
        a, b = 8 + (r & 7), 8 + (t & 7)
        ci = _sx(t | ((h >> 12) & 1) << 5, 6)
        if q == 0:
            if f == 0:  # C.ADDI4SPN
                imm = (h >> 7 & 15) << 6 | (h >> 11 & 3) << 4 | (h >> 5 & 1) << 3 | (h >> 6 & 1) << 2
                need(imm != 0, "reserved C.ADDI4SPN")
                return _Insn(2, "addi", b, SP, imm=imm)
            if f in (2, 6):  # C.LW, C.SW
                imm = (h >> 5 & 1) << 6 | (h >> 10 & 7) << 3 | (h >> 6 & 1) << 2
                return _Insn(2, "lw", b, a, imm=imm) if f == 2 else _Insn(2, "sw", 0, a, b, imm)
        if q == 1:
            if f in (0, 2):  # C.ADDI/C.NOP, C.LI
                return _Insn(2, "addi", r, r if f == 0 else 0, imm=ci)
            if f in (1, 5):  # RV32 C.JAL, C.J
                imm = ((h >> 12 & 1) << 11 | (h >> 11 & 1) << 4 | (h >> 9 & 3) << 8 |
                       (h >> 8 & 1) << 10 | (h >> 7 & 1) << 6 | (h >> 6 & 1) << 7 |
                       (h >> 3 & 7) << 1 | (h >> 2 & 1) << 5)
                return _Insn(2, "jal", int(f == 1), imm=_sx(imm, 12))
            if f == 3:
                if r != SP:
                    need(r and ci, "reserved C.LUI")
                    return _Insn(2, "lui", r, imm=ci << 12)
                imm = ((h >> 12 & 1) << 9 | (h >> 3 & 3) << 7 | (h >> 5 & 1) << 6 |
                       (h >> 2 & 1) << 5 | (h >> 6 & 1) << 4)
                return _Insn(2, "addi", SP, SP, imm=_sx(imm, 10))
            if f == 4:
                return _Insn(2, "alu", a)
            if f in (6, 7):  # C.BEQZ/C.BNEZ; analyze both edges
                imm = ((h >> 12 & 1) << 8 | (h >> 5 & 3) << 6 | (h >> 2 & 1) << 5 |
                       (h >> 10 & 3) << 3 | (h >> 3 & 3) << 1)
                return _Insn(2, "branch", rs1=a, imm=_sx(imm, 9))
        if q == 2:
            if f == 0:
                return _Insn(2, "alu", r)  # C.SLLI
            if f == 2:
                imm = (h >> 2 & 3) << 6 | (h >> 12 & 1) << 5 | (h >> 4 & 7) << 2
                return _Insn(2, "lw", r, SP, imm=imm)
            if f == 4:
                link = (h >> 12) & 1
                if t == 0 and r != 0:  # C.JR / C.JALR, never C.EBREAK
                    return _Insn(2, "jalr", link, r)
                if t != 0:  # C.MV / C.ADD
                    return _Insn(2, "add", r, r if link else 0, t)
            if f == 6:
                imm = (h >> 7 & 3) << 6 | (h >> 9 & 15) << 2
                return _Insn(2, "sw", 0, SP, t, imm)
        raise VerificationError("unsupported compressed instruction in route scan")

    need(h & 31 != 31, "unsupported instruction length in route scan")
    w, = unpack_from("<I", _slice(buf, off, 4))
    op, rd, f, a, b = w & 127, w >> 7 & 31, w >> 12 & 7, w >> 15 & 31, w >> 20 & 31
    i = _sx(w >> 20, 12)
    if op in (0x17, 0x37):
        return _Insn(4, "lui" if op == 0x37 else "auipc", rd, imm=w & 0xFFFFF000)
    if op == 0x6F:
        imm = (w >> 31) << 20 | (w >> 12 & 255) << 12 | (w >> 20 & 1) << 11 | (w >> 21 & 1023) << 1
        return _Insn(4, "jal", rd, imm=_sx(imm, 21))
    if op == 0x63:
        imm = (w >> 31) << 12 | (w >> 7 & 1) << 11 | (w >> 25 & 63) << 5 | (w >> 8 & 15) << 1
        return _Insn(4, "branch", rs1=a, rs2=b, imm=_sx(imm, 13))
    if op in (0x67, 0x13) and f == 0:
        return _Insn(4, "jalr" if op == 0x67 else "addi", rd, a, imm=i)
    if op == 3:
        return _Insn(4, "lw" if f == 2 else "load", rd, a, imm=i)
    if op == 0x23:
        return _Insn(4, "sw" if f == 2 else "store", rs1=a, rs2=b, imm=_sx((w >> 25) << 5 | rd, 12))
    if op == 0x33 and (w >> 25, f) == (0, 0):
        return _Insn(4, "add", rd, a, b)
    if op in (0x13, 0x33) or (op == 0x73 and f):
        return _Insn(4, "alu", rd)
    if op == 0x0F:
        return _Insn(4, "fence")
    raise VerificationError("unsupported RV32 instruction in route scan")


def _heads(buf, start):
    rows, off = {}, 0
    while off < len(buf):
        i = _decode(buf, off)
        rows[start + off] = i
        off += i.size
    return rows


def _ret(i):
    return (i.op, i.rd, i.rs1, i.imm) == ("jalr", 0, RA, 0)


def _flow(rows, start):
    # Must constants with defining PCs. Merge disagreed paths to unknown;
    # callee-saved registers survive an ordinary call, caller-saved do not.
    states = {start: ((0, ()),) + (None,) * 31}
    work = deque([start])
    while work:
        pc = work.popleft()
        i, old = rows[pc], states[pc]
        regs = list(old)
        nexts = (pc + i.size,)
        if i.op == "branch":
            nexts += (pc + i.imm,)
        elif i.op in ("jal", "jalr"):
            if _ret(i):
                continue
            if i.op == "jal" and i.rd == 0:
                nexts = (pc + i.imm,)
            else:
                need(i.rd == RA, f"unsupported indirect transfer or link register at {pc:#x}")
                need(i.op != "jal" or pc + i.imm not in rows, "internal linked jump in setup")
                for r in (RA, 5, 6, 7, *range(10, 18), *range(28, 32)):
                    regs[r] = None
        elif i.rd:
            value = None
            if i.op in ("lui", "auipc"):
                value = ((i.imm + (pc if i.op == "auipc" else 0)) & MASK, (pc,))
            elif i.op == "addi" and old[i.rs1] is not None:
                v, trace = old[i.rs1]
                value = ((v + i.imm) & MASK, trace + (pc,))
            elif i.op == "add" and old[i.rs1] is not None and old[i.rs2] is not None:
                v, trace = old[i.rs1]
                w, trace2 = old[i.rs2]
                value = ((v + w) & MASK, trace + trace2 + (pc,))
            regs[i.rd] = value
        out = tuple(regs)
        for dst in nexts:
            need(dst in rows, f"setup control edge leaves instruction heads at {dst:#x}")
            incoming = states.get(dst)
            merged = out if incoming is None else tuple(v if v == w else None for v, w in zip(out, incoming))
            if merged != incoming:
                states[dst] = merged
                work.append(dst)
    return states


def _setup_route(code, extent, replacement=False):
    start, size = extent
    rows = _heads(_at(code, start, size), start)
    selector = (_Insn(4, "lui", S9, imm=BODY_PAGE) if replacement else
                _Insn(4, "addi", S9, S2, imm=-1002))
    need(rows.get(SITE) == selector, "startup s9 selector instruction mismatch")
    need(rows.get(CALL) == _Insn(2, "jalr", RA, S9) and CALL + 2 == RETURN and RETURN in rows,
         "startup C.JALR s9 or its continuation mismatch")

    # A matching SP slot load in the straight-line return epilogue is a
    # restore, not a second initialization. Count all heads, even dead ones.
    saves = {i.imm for pc, i in rows.items() if pc < SITE and (i.op, i.rs1, i.rs2) == ("sw", SP, S9)}
    defs, restores = [], []
    for pc, i in rows.items():
        if i.rd != S9:
            continue
        tail = pc + i.size
        while tail in rows and rows[tail].op not in ("jal", "jalr", "branch"):
            tail += rows[tail].size
        if i.op == "lw" and i.rs1 == SP and i.imm in saves and tail in rows and _ret(rows[tail]):
            restores.append(pc)
        else:
            defs.append(pc)
    need(defs == [SITE], "startup: s9 selector is not its sole non-restore definition")

    states = _flow(rows, start)
    s2 = states.get(SITE, (None,) * 32)[S2]
    need(s2 is not None and s2[0] == S2_BASE, "incoming startup s2 is not the required must constant")
    target = BODY_PAGE if replacement else NATIVE_POP
    calls = {}
    for pc, regs in states.items():
        i = rows[pc]
        if i.rd == RA and i.op == "jal":
            calls[pc] = ((pc + i.imm) & MASK, ())
        elif i.rd == RA and i.op == "jalr" and regs[i.rs1] is not None:
            v, trace = regs[i.rs1]
            calls[pc] = (((v + i.imm) & MASK) & ~1, trace)
    pop = calls.get(CALL)
    need(pop is not None and pop[0] == target and pop[1][-1:] == (SITE,),
         "startup C.JALR does not receive the selected s9 value")
    need([pc for pc, i in rows.items() if i.op == "jalr" and i.rs1 == S9] == [CALL],
         "startup s9 indirect-use inventory mismatch")

    uses = {}
    for name, dest in (("general_getter", GETTER), ("logging", LOGGER)):
        found = [(pc, trace) for pc, (value, trace) in calls.items() if value == dest]
        need(len(found) == 1, f"startup: expected one resolved {name} call")
        pc, trace = found[0]
        delta = dest - S2_BASE
        defs_from_s2 = [p for p in trace if rows[p].op == "addi" and rows[p].rs1 == S2
                        and rows[p].imm == delta and states[p][S2] is not None and states[p][S2][0] == S2_BASE]
        need(len(defs_from_s2) == 1, f"startup: {name} target is not formed from s2")
        uses[name] = dict(addi_pc=defs_from_s2[0], immediate=delta, call_pc=pc,
                          target=dest, continuation=pc + rows[pc].size)
    return dict(s2=S2_BASE, s2_definitions=s2[1], s2_uses=uses, s9_init_pc=SITE,
                s9_init_form=selector.op, s9_immediate=selector.imm, s9_restores=restores,
                call_form="c.jalr s9", call_pc=CALL, call_width=2, link_register=RA,
                continuation=RETURN, target=target)


def _digest_is_for(code, data, label):
    need(data[DIGEST_LO:DIGEST_HI] == sha256(code).digest(), f"{label}: wrong raw DATA CODE digest")


def _parent(code, data, elf, manifest):
    _pin(code, PARENT_CODE_SHA, "W20 CODE", CODE_SIZE)
    _pin(data, PARENT_DATA_SHA, "W20 raw DATA", DATA_SIZE)
    _pin(elf, PARENT_ELF_SHA, "W20 ELF")
    _pin(manifest, MANIFEST_SHA, "selected manifest")
    _digest_is_for(code, data, "W20")
    spans = _reservations(manifest)
    _vacant_page(code, spans, BODY_PAGE)
    extent = _ELF(elf).w20_setup(code)
    startup = _setup_route(code, extent)
    i = _decode(_at(code, RUNTIME_CALL, 4), 0)
    need((i.op, i.size, i.rd, RUNTIME_CALL + i.imm) == ("jal", 4, RA, NATIVE_POP),
         "runtime native pop JAL mismatch")
    return spans, extent, dict(
        code_sha256=PARENT_CODE_SHA, data_sha256=PARENT_DATA_SHA, elf_sha256=PARENT_ELF_SHA,
        selected_manifest_sha256=MANIFEST_SHA, raw_elf_sections=list(W20_LAYOUT), startup=startup,
        empty_page=[BODY_PAGE, BODY_PAGE + PAGE_SIZE], runtime_caller=RUNTIME,
        runtime_call=dict(pc=RUNTIME_CALL, target=NATIVE_POP, continuation=RUNTIME_CALL + i.size),
        gate_call=GATE_CALL, gate_entry=GATE_ENTRY)


def verify_parent(code, data, elf, selected_manifest):
    """Return metadata after pinning and independently checking W20."""
    return _parent(code, data, elf, selected_manifest)[2]


def _same_outside(parent, child, exceptions, origin, label):
    cursor = 0
    for lo, hi in (*exceptions, (len(parent), len(parent))):
        need(cursor <= lo <= hi <= len(parent), "invalid delta allowlist")
        if parent[cursor:lo] != child[cursor:lo]:
            bad = next(i for i in range(cursor, lo) if parent[i] != child[i])
            raise VerificationError(f"{label}: unexpected byte change at {origin + bad:#x}")
        cursor = hi


def _compare_images(code, data, spans, child, child_data, body, page):
    # Public caller verifies the independent body pin before reaching here.
    need(type(child) is bytes and len(child) == len(code) == CODE_SIZE, "candidate CODE size")
    need(type(child_data) is bytes and len(child_data) == len(data) == DATA_SIZE, "candidate raw DATA size")
    need(type(body) is bytes and 0 < len(body) <= PAGE_SIZE and len(body) % 2 == 0, "invalid supplied body size")
    _vacant_page(code, spans, page)  # even when refuting the old headers page
    need(page == BODY_PAGE, "noncanonical body page")
    _digest_is_for(child, child_data, "candidate")
    need(_decode(_at(child, SITE, 4), 0) == _Insn(4, "lui", S9, imm=page),
         "candidate selector must be the 32-bit LUI s9 for the body page")
    need(_at(child, page, len(body)) == body, "candidate body differs from independently supplied body")
    _same_outside(code, child, ((SITE - BASE, SITE - BASE + 4), (page - BASE, page - BASE + len(body))),
                  BASE, "CODE")
    _same_outside(data, child_data, ((DIGEST_LO, DIGEST_HI),), 0, "raw DATA")


def compare_candidate(parent_code, parent_data, parent_elf, selected_manifest,
                      candidate_code, candidate_data, body, *, body_addr=BODY_PAGE):
    """Check an untrusted candidate against W20 and independent reviewed W22 body bytes.

    No candidate SHA is assumed on this path. The body identity is fixed by
    s8, never by a digest or body read out of the candidate under test.
    """
    _pin(body, BODY_SHA, "supplied body", BODY_SIZE)
    spans, extent, before = _parent(parent_code, parent_data, parent_elf, selected_manifest)
    _compare_images(parent_code, parent_data, spans, candidate_code, candidate_data, body, body_addr)
    after = _setup_route(candidate_code, extent, replacement=True)
    need(after["s2_uses"] == before["startup"]["s2_uses"], "candidate changed the other s2 call routes")
    return dict(parent=before, startup=after, body_sha256=BODY_SHA,
                candidate_code_sha256=sha256(candidate_code).hexdigest(),
                candidate_data_sha256=sha256(candidate_data).hexdigest(),
                allowed_code_spans=[[SITE, SITE + 4], [body_addr, body_addr + len(body)]],
                allowed_raw_data_span=[DIGEST_LO, DIGEST_HI], all_other_bytes_equal=True)


def _linked_w22(child_elf):
    _pin(child_elf, CHILD_ELF_SHA, "W22 ELF")
    elf = _ELF(child_elf)
    i, j = elf.section(".id_pop"), elf.section(".pop_target")
    a, b = elf.rows[i], elf.rows[j]
    need(a[1] == 1 and a[2] & 6 == 6 and (a[3], a[5]) == (BODY_PAGE, BODY_SIZE),
         "W22 ELF: .id_pop body placement or size")
    need(b[1] == 1 and b[5] == 4, "W22 ELF: .pop_target must contain one word")
    body, route = elf.contents(i), elf.contents(j)
    _pin(body, BODY_SHA, "W22 ELF .id_pop", BODY_SIZE)
    _pin(route, TARGET_SHA, "W22 ELF .pop_target", 4)
    return body, route


def verify_w22(parent_code, parent_data, parent_elf, selected_manifest, child_code, child_data, child_elf):
    """Check both real raw pairs and both links, with the body taken only from the pinned W22 ELF."""
    _pin(child_code, CHILD_CODE_SHA, "W22 CODE", CODE_SIZE)
    _pin(child_data, CHILD_DATA_SHA, "W22 raw DATA", DATA_SIZE)
    body, route = _linked_w22(child_elf)
    need(_at(child_code, SITE, 4) == route, "W22 RAW/ELF mismatch: .pop_target")
    result = compare_candidate(parent_code, parent_data, parent_elf, selected_manifest, child_code, child_data, body)
    return dict(result, candidate_elf_sha256=CHILD_ELF_SHA, route_sha256=TARGET_SHA)
