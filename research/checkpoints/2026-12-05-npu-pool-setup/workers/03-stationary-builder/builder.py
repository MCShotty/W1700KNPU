"""Read-only stationary check for the RV32 cold builder; not a patcher."""

import argparse
import hashlib
import json
import os
from pathlib import Path
from stat import S_ISREG
from struct import Struct
from typing import NamedTuple

CODE_BASE = 0x84000000
START, END = 0x84004e76, 0x84004f4a
WINDOW = (0x8405b000, 0x8405b800)
PARENT_SHA256 = "6114c8d663a9a7269f5bbbb4b0b4ab2b8bba568954669105448c647bf3041f71"
MAX_FILE = 64 * 1024 * 1024

# s2 original PCs : RV32IMAC encodings of s3 (word notation, packed LE below).
_ROWS = [row.split(":") for row in """
4e76:47f1     4e78:ba8fd717 4e7c:d2f72223 4e80:ba8fd797 4e84:d207a023
4e88:47f5     4e8a:ba8fd717 4e8e:d0f72f23 4e92:ba8fd797 4e96:d007ad23
4e9a:47cd     4e9c:ba8fd717 4ea0:d0f72e23 4ea4:ba8fd797 4ea8:d007ac23
4eac:47d1     4eae:1141     4eb0:08a00513 4eb4:ba8fd717 4eb8:d0f72823
4ebc:c606     4ebe:ba8fd797 4ec2:d007a523 4ec6:c422     4ec8:2e25
4eca:7ea1a023 4ece:4781     4ed0:6711     4ed2:00f51023 4ed6:0785
4ed8:0509     4eda:fee79ce3 4ede:4549     4ee0:ba8fd797 4ee4:cc079223
4ee8:7c019c23 4eec:2e11     4eee:7ca1ae23 4ef2:4781     4ef4:671d
4ef6:00f51023 4efa:0785     4efc:0509     4efe:fee79ce3 4f02:ba8ff417
4f06:79a40413 4f0a:401c     4f0c:e799     4f0e:06400513 4f12:af8ff0ef
4f16:401c     4f18:dbfd     4f1a:6739     4f1c:973e     4f1e:00079023
4f22:0789     4f24:fef71de3 4f28:4575     4f2a:2cd9     4f2c:40b2
4f2e:4422     4f30:ba8fd797 4f34:c8a7a823 4f38:ba8fd797 4f3c:c6079e23
4f40:7e019623 4f44:4501     4f46:0141     4f48:8082
""".split()]
BOUNDARIES = tuple(CODE_BASE + int(pc, 16) for pc, _ in _ROWS)
ORIGINAL = b"".join(int(word, 16).to_bytes(len(word) // 2, "little") for _, word in _ROWS)


class Redirect(NamedTuple):
    pc: int
    target: int
    join: int
    route: str
    tail_role: str


# s1 targets and s4 original store words, joins, and compiled hook digests.
_INHERITED = (
    (Redirect(0x84004ed2, 0x84059000, 0x84004ede, "w26_small_route",
              "Small fill's old index/pointer increments and back edge."),
     "2310f500", "a0e2daf9503bc5319f09e72a09a4be7b9cc6e7a092dae77e667d829729cca8eb"),
    (Redirect(0x84004ef6, 0x840590a0, 0x84004f02, "w26_regular_route",
              "Regular fill's old index/pointer increments and back edge."),
     "2310f500", "9ee5f8c9b8a2deae611a3f9f08c9739cf6fd58d30ede45f97527828b3bf2d355"),
    (Redirect(0x84004f1e, 0x84059140, 0x84004f28, "w26_zero_route",
              "Resident zero fill's old pointer increment and back edge."),
     "23900700", "7dc3134822239f261c70a7b17ba81c73699a183014a557191686b0ecd0e66f93"),
)
_NEW = (
    (0x84004e78, 0x84004ec6, "w28_boot_route",
     "Inline descriptors and native frame/argument setup, including the old ra save."
     " The route owes that frame and a0=0x8a before the live s0 save and getter."),
    (0x84004eca, 0x84004ece, "w28_small_ptr_route", ""),
    (0x84004ee4, 0x84004eec, "w28_small_clear_route",
     "Second old small cursor clear (gp+0x7d8 halfword)."),
    (0x84004eee, 0x84004ef2, "w28_regular_ptr_route", ""),
    (0x84004f34, 0x84004f44, "w28_finish_route",
     "Old second AUIPC and two final halfword clears; caller ra/s0 restores precede the hook."),
)
GETTERS = ((0x84004ec8, 0x84005200, 0x84004eca),
           (0x84004eec, 0x84005200, 0x84004eee),
           (0x84004f2a, 0x84005200, 0x84004f2c))
DELAY = (0x84004f12, 0x8400420a, 0x84004f16)
RET = 0x84004f48
_BRANCHES = {0x84004eda: ("bne", 0x84004ed2), 0x84004efe: ("bne", 0x84004ef6),
             0x84004f24: ("bne", 0x84004f1e), 0x84004f0c: ("c.bnez", 0x84004f1a),
             0x84004f18: ("c.beqz", 0x84004f0e)}


class VerificationError(ValueError):
    pass


def _need(ok, message):
    if not ok:
        raise VerificationError(message)


def _pc(pc):
    return f"0x{pc:08x}"


def _same(expected, actual, start, label):
    _need(len(expected) == len(actual), f"{label}: length mismatch")
    if expected != actual:
        offset = next(i for i, (a, b) in enumerate(zip(expected, actual)) if a != b)
        raise VerificationError(f"{label}: byte mismatch at {_pc(start + offset)}")


def _width(low):
    return 2 if low & 3 != 3 else (4 if low & 0x1f != 0x1f else 0)


def _layout(span, label):
    _need(len(span) == 212 and len(BOUNDARIES) == 69, f"{label}: expected 212 bytes / 69 starts")
    insns = {}
    off = 0
    for pc, end in zip(BOUNDARIES, BOUNDARIES[1:] + (END,)):
        size = _width(span[off])
        _need(size and pc == START + off and pc + size == end,
              f"{label}: instruction boundary mismatch at {_pc(START + off)}")
        insns[pc] = (size, int.from_bytes(span[off:off + size], "little"))
        off += size
    return insns


def _signed(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def _jal_x0(pc, target):
    imm = target - pc
    _need(-(1 << 20) <= imm < (1 << 20) and imm % 2 == 0, f"{_pc(pc)}: JAL displacement")
    word = (0x6f | ((imm & 0x100000) << 11) | ((imm & 0x7fe) << 20)
            | ((imm & 0x800) << 9) | (imm & 0xff000))
    return word.to_bytes(4, "little")


def _jal(pc, word):
    _need(word & 0x7f == 0x6f, f"{_pc(pc)}: expected JAL")
    imm = ((word >> 11 & 0x100000) | (word >> 20 & 0x7fe)
           | (word >> 9 & 0x800) | (word & 0xff000))
    return (word >> 7 & 31), pc + _signed(imm, 21)


def _cj(pc, word):
    imm = ((word >> 1 & 0x800) | (word >> 7 & 0x10) | (word >> 1 & 0x300)
           | (word << 2 & 0x400) | (word >> 1 & 0x40) | (word << 1 & 0x80)
           | (word >> 2 & 0xe) | (word << 3 & 0x20))
    return pc + _signed(imm, 12)


def _branch(pc, word, size):
    if size == 4:
        _need(word >> 12 & 7 == 1, f"{_pc(pc)}: expected BNE")
        imm = ((word >> 19 & 0x1000) | (word << 4 & 0x800)
               | (word >> 20 & 0x7e0) | (word >> 7 & 0x1e))
        return "bne", pc + _signed(imm, 13)
    _need(word >> 7 & 7 == 7, f"{_pc(pc)}: expected compressed branch on a5")
    imm = ((word >> 4 & 0x100) | (word >> 7 & 0x18) | (word << 1 & 0xc0)
           | (word >> 2 & 6) | (word << 3 & 0x20))
    return ("c.bnez" if word & 0xe003 == 0xe001 else "c.beqz"), pc + _signed(imm, 9)


def _flow(insns, redirects, label):
    # This graph is for byte-verified spans only. Model a returning native call
    # by its link and an off-span adapter by its documented native rejoin.
    hooks = {r.pc: r for r in redirects}
    edges, branches = {}, {}
    getters, delay, returns = [], [], []
    for pc, (size, word) in insns.items():
        link = pc + size
        edges[pc] = (link,)
        cop, op = word & 0xe003, word & 0x7f
        if pc in hooks:
            r = hooks[pc]
            _need(size == 4 and _jal(pc, word) == (0, r.target), f"{label}: bad redirect at {_pc(pc)}")
            edges[pc] = (r.join,)
        elif size == 2 and cop == 0x2001:  # RV32 C.JAL, implicit rd=ra
            getters.append((pc, _cj(pc, word), link))
        elif size == 4 and op == 0x6f:
            rd, target = _jal(pc, word)
            _need(rd == 1, f"{label}: non-linking JAL at {_pc(pc)}")
            delay.append((pc, target, link))
        elif (size == 4 and op == 0x63) or (size == 2 and cop in (0xe001, 0xc001)):
            branches[pc] = _branch(pc, word, size)
            edges[pc] = (link, branches[pc][1])
        elif (size, word) == (2, 0x8082):  # c.jr ra
            returns.append(pc)
            edges[pc] = ()
    _need(tuple(getters) == GETTERS, f"{label}: expected three compressed getter targets and links")
    _need(delay == [DELAY], f"{label}: expected native 32-bit delay call and link")
    _need(branches == _BRANCHES and returns == [RET], f"{label}: native branch or return mismatch")
    _need(all(dst in insns for successors in edges.values() for dst in successors),
          f"{label}: native edge is not an instruction start")
    reached, pending = set(), [START]
    while pending:
        pc = pending.pop()
        if pc not in reached:
            reached.add(pc)
            pending.extend(edges[pc])
    tails = {pc for r in redirects for pc in insns if r.pc + 4 <= pc < r.join}
    _need(set(insns) - reached == tails and RET in reached, f"{label}: unexpected native reachability")
    return len(reached), getters, delay[0], returns[0]


def verify_spans(parent, child, targets):
    """Verify two 212-byte spans; targets maps the five W28 names to trusted PCs."""
    layout = _layout(ORIGINAL, "original")
    names = {name for _, _, name, _ in _NEW}
    _need(set(targets) == names, "need the five builder adapter symbols")
    values = list(targets.values())
    _need(all(isinstance(pc, int) and WINDOW[0] <= pc <= WINDOW[1] - 2 and pc % 2 == 0
              for pc in values) and len(set(values)) == len(names), "invalid W28 adapter addresses")

    expected = bytearray(ORIGINAL)

    def install(r, word):
        _need(r.pc in layout and layout[r.pc][0] == 4 and r.join in layout and r.join >= r.pc + 4,
              f"{r.route}: invalid hook or rejoin boundary")
        expected[r.pc - START:r.pc - START + 4] = word

    inherited = tuple(r for r, _, _ in _INHERITED)
    for r, old, digest in _INHERITED:
        _same(bytes.fromhex(old), ORIGINAL[r.pc - START:r.pc - START + 4], r.pc, "s4 old store")
        word = _jal_x0(r.pc, r.target)
        _need(hashlib.sha256(word).hexdigest() == digest, f"{r.route}: s4 hook digest mismatch")
        install(r, word)
    parent_layout = _layout(parent, "W27 builder")
    _same(expected, parent, START, "W27 builder")
    added = tuple(Redirect(pc, targets[name], join, name, role) for pc, join, name, role in _NEW)
    for r in added:
        install(r, _jal_x0(r.pc, r.target))
    child_layout = _layout(child, "W28 builder")
    _same(expected, child, START, "W28 builder")

    # Decode the unchanged PC-relative slot address at its original PC.
    slot_pc = 0x84004f02
    auipc, addi = (child_layout[pc][1] for pc in (slot_pc, slot_pc + 4))
    slot = (slot_pc + (auipc & 0xfffff000) + _signed(addi >> 20, 12)) & 0xffffffff
    _need(slot == 0x3e90469c, "native wait slot address mismatch")
    original_count, *_ = _flow(layout, (), "original")
    parent_count, *_ = _flow(parent_layout, inherited, "W27")
    child_count, getters, delay, ret = _flow(child_layout, inherited + added, "W28")

    def call(row, opcode):
        return dict(zip(("pc", "target", "ra"), map(_pc, row)), opcode=opcode)

    return {
        "span": [_pc(START), _pc(END)], "bytes": len(ORIGINAL), "boundaries": len(layout),
        "native_reachable": {"original": original_count, "W27": parent_count, "W28": child_count},
        "getters": [call(row, "c.jal") for row in getters],
        "wait": {"slot": _pc(slot), "delay_arg": 100, "delay": call(delay, "jal ra"),
                 "retry_pc": _pc(_BRANCHES[0x84004f18][1]),
                 "nonzero_pc": _pc(_BRANCHES[0x84004f0c][1])},
        "return": {"pc": _pc(ret), "opcode": "c.jr ra"},
        "redirects": [{"site": _pc(r.pc), "target": _pc(r.target), "rejoin": _pc(r.join),
                       "route": r.route,
                       "retained_unreachable": {"span": [_pc(r.pc + 4), _pc(r.join)],
                                                "role": r.tail_role} if r.tail_role else None}
                      for r in sorted(inherited + added)],
    }


# Minimal reader for named definitions in a linked little-endian RV32 ELF32.
_EHDR = Struct("<16sHHIIIIIHHHHHH")
_SHDR = Struct("<10I")
_SYM = Struct("<IIIBBH")


def _elf_routes(elf):
    _need(_EHDR.size <= len(elf) <= MAX_FILE, "ELF size out of bounds")
    ident, kind, machine, ver, _, _, shoff, _, ehsize, _, _, shsize, count, _ = _EHDR.unpack_from(elf)
    _need(ident[:7] == b"\x7fELF\x01\x01\x01" and (kind, machine, ver) == (2, 243, 1)
          and ehsize == _EHDR.size, "expected linked little-endian RV32 ELF32")
    _need(shsize == _SHDR.size and 0 < count <= 4096 and ehsize <= shoff <= len(elf) - shsize * count,
          "ELF section table out of bounds")
    sections = [_SHDR.unpack_from(elf, shoff + i * shsize) for i in range(count)]
    wanted = {name.encode(): name for _, _, name, _ in _NEW}
    max_name = max(map(len, wanted))
    found, scanned = {}, 0
    for _, typ, _, _, off, size, link, _, _, entsize in sections:
        if typ != 2:  # SHT_SYMTAB
            continue
        _need(0 < link < count and entsize == _SYM.size and size % entsize == 0
              and off + size <= len(elf), "ELF symbol table out of bounds")
        _, strtype, _, _, strbase, strlen, *_ = sections[link]
        _need(strtype == 3 and strbase + strlen <= len(elf), "ELF string table out of bounds")
        scanned += size // entsize
        _need(scanned <= 65536, "too many ELF symbols")
        for pos in range(off, off + size, entsize):
            si, pc, extent, _, _, ndx = _SYM.unpack_from(elf, pos)
            _need(si < strlen, "ELF symbol name offset out of bounds")
            at = strbase + si
            stop = elf.find(b"\0", at, min(strbase + strlen, at + max_name + 1))
            name = wanted.get(elf[at:stop]) if stop >= 0 else None
            if name is None or ndx == 0:
                continue
            _need(name not in found and 0 < ndx < count, f"{name}: ambiguous or invalid ELF definition")
            _, sectype, flags, addr, payload, nbytes, *_ = sections[ndx]
            _need(sectype == 1 and flags & 6 == 6 and payload + nbytes <= len(elf)
                  and addr <= pc < addr + nbytes and WINDOW[0] <= pc < WINDOW[1] and pc % 2 == 0,
                  f"{name}: not executable file-backed code in W28 window")
            begin = payload + pc - addr
            width = _width(elf[begin])
            length = extent or width  # allow un-sized assembly labels
            _need(width and width <= length and pc + length <= min(addr + nbytes, WINDOW[1]),
                  f"{name}: ELF symbol extent out of bounds")
            found[name] = (pc, elf[begin:begin + length])
    _need(len(found) == len(wanted), "missing builder adapter definitions in ELF")
    return found


def verify_images(parent, child, elf):
    """Structural check on flat CODE images and ELF bytes; does not authenticate inputs."""
    _need(WINDOW[1] - CODE_BASE <= len(parent) == len(child) <= MAX_FILE,
          "expected same-sized flat CODE images covering the W28 window")
    linked = _elf_routes(elf)
    lo, hi = START - CODE_BASE, END - CODE_BASE
    report = verify_spans(parent[lo:hi], child[lo:hi], {name: pc for name, (pc, _) in linked.items()})
    for name, (pc, code) in linked.items():
        off = pc - CODE_BASE
        _same(code, child[off:off + len(code)], pc, name + " ELF/CODE")

    # Fence all other bytes, including the whole leaf-to-builder gap and the
    # inherited fill code. The four-byte standalone hook is another verifier's job.
    p, c = memoryview(parent), memoryview(child)
    lo = 0
    for start, end in ((0x84004ccc, 0x84004cd0), (START, END), WINDOW):
        hi = start - CODE_BASE
        _same(p[lo:hi], c[lo:hi], CODE_BASE + lo, "outside W28 regions")
        lo = end - CODE_BASE
    _same(p[lo:], c[lo:], CODE_BASE + lo, "outside W28 regions")
    return report


def _read_file(path):
    path = Path(path)
    info = path.stat()
    _need(S_ISREG(info.st_mode) and info.st_size <= MAX_FILE, "expected a bounded local regular file")
    with path.open("rb") as f:
        data = f.read(MAX_FILE + 1)
    _need(len(data) <= MAX_FILE, "local file is too large")
    return data


def verify_actual(parent_path, child_path, elf_path):
    """Local input mode with the s1 W27 parent identity pin in addition to byte checks."""
    parent = _read_file(parent_path)
    digest = hashlib.sha256(parent).hexdigest()
    _need(digest == PARENT_SHA256, "parent is not the pinned W27 CODE from s1")
    report = verify_images(parent, _read_file(child_path), _read_file(elf_path))
    report["pinned_parent_sha256"] = digest
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for arg, env in (("parent", "W28_PARENT_CODE"), ("child", "W28_CHILD_CODE"), ("elf", "W28_ELF")):
        parser.add_argument("--" + arg, default=os.environ.get(env), help=f"local path (default ${env})")
    args = parser.parse_args(argv)
    if not (args.parent and args.child and args.elf):
        parser.error("provide --parent, --child and --elf or their environment variables")
    try:
        report = verify_actual(args.parent, args.child, args.elf)
    except (OSError, VerificationError) as error:
        parser.exit(1, f"builder verification failed: {error}\n")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
