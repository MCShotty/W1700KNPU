"""Join visible RV32I+C transfers and ABI witnesses to immutable, flat CODE."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import stat
from typing import Iterable, Iterator

BASE = 0x84000000
LIMIT = 1 << 32
MASK = LIMIT - 1


class EvidenceError(ValueError):
    """A CODE, scope, or required-witness mismatch, not a runtime finding."""


def read_offline(path: str | Path, max_bytes: int = 128 << 20) -> bytes:
    """Read one size-bounded, ordinary local artifact; not a device or stream."""
    path = Path(path)
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= max_bytes:
        raise EvidenceError(f"not a bounded nonempty regular file: {path}")
    with path.open("rb") as f:
        data = f.read(info.st_size + 1)
    if len(data) != info.st_size:
        raise EvidenceError(f"file size changed while reading: {path}")
    return data


@dataclass(frozen=True)
class CodeImage:
    data: bytes
    base: int = BASE

    def __post_init__(self) -> None:
        if type(self.data) is not bytes or not self.data:
            raise EvidenceError("CODE must be nonempty immutable bytes")
        if (type(self.base) is not int or self.base < 0 or self.base % 2
                or self.base + len(self.data) > LIMIT):
            raise EvidenceError("CODE needs an even RV32 base and a nonwrapping span")

    def check_range(self, start: int, stop: int) -> None:
        if (type(start) is not int or type(stop) is not int or start % 2
                or stop % 2 or not self.base <= start < stop <= self.base + len(self.data)):
            raise EvidenceError(f"not a nonempty halfword-aligned CODE range: {start!r}:{stop!r}")

    def span(self, start: int, stop: int) -> bytes:
        self.check_range(start, stop)
        return self.data[start - self.base:stop - self.base]


@dataclass(frozen=True)
class Transfer:
    pc: int
    width: int
    word: int
    mnemonic: str
    rd: int
    target: int | None = None
    rs1: int | None = None
    offset: int | None = None

    @property
    def link_value(self) -> int | None:
        return (self.pc + self.width) & MASK if self.rd else None

    def evidence(self) -> dict:
        return dict(pc=self.pc, width=self.width, bytes_le=self.word.to_bytes(self.width, "little").hex(),
                    mnemonic=self.mnemonic, target=self.target, link_register=self.rd or None,
                    link_value=self.link_value, rs1=self.rs1, offset=self.offset,
                    return_form=(self.rd == 0 and self.rs1 in (1, 5) and self.offset == 0))


def _signed(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def iter_instructions(code: CodeImage, start: int, stop: int) -> Iterator[tuple[int, int, int]]:
    """Yield (PC, width, word) on a declared instruction span, not arbitrary data."""
    code.check_range(start, stop)
    pc = start
    while pc < stop:
        i = pc - code.base
        h = int.from_bytes(code.data[i:i + 2], "little")
        if h & 3 != 3:
            width, word = 2, h
        else:
            if h & 0x1f == 0x1f:
                raise EvidenceError(f"unsupported >=48-bit instruction prefix at {pc:#010x}")
            if pc + 4 > stop:
                raise EvidenceError(f"range ends inside instruction at {pc:#010x}")
            width, word = 4, int.from_bytes(code.data[i:i + 4], "little")
        yield pc, width, word
        pc += width


def _decode(pc: int, width: int, w: int) -> Transfer | None:
    if width == 4:
        op, rd = w & 0x7f, (w >> 7) & 31
        if op == 0x6f:
            imm = (((w >> 31) & 1) << 20 | ((w >> 21) & 0x3ff) << 1
                   | ((w >> 20) & 1) << 11 | (w & 0xff000))
            offset = _signed(imm, 21)
            return Transfer(pc, width, w, "jal", rd, (pc + offset) & MASK, offset=offset)
        if op == 0x67 and (w >> 12) & 7 == 0:
            return Transfer(pc, width, w, "jalr", rd, rs1=(w >> 15) & 31, offset=_signed(w >> 20, 12))
    elif w & 3 == 1 and w >> 13 in (1, 5):  # funct3=1 is C.JAL on RV32
        imm = (((w >> 12) & 1) << 11 | ((w >> 11) & 1) << 4
               | ((w >> 9) & 3) << 8 | ((w >> 8) & 1) << 10
               | ((w >> 7) & 1) << 6 | ((w >> 6) & 1) << 7
               | ((w >> 3) & 7) << 1 | ((w >> 2) & 1) << 5)
        offset = _signed(imm, 12)
        rd = int(w >> 13 == 1)
        return Transfer(pc, width, w, "c.jal" if rd else "c.j", rd, (pc + offset) & MASK, offset=offset)
    elif w & 3 == 2 and w >> 12 in (8, 9) and w & 0x7c == 0:
        rs1 = (w >> 7) & 31
        if rs1:  # exclude reserved rs1=0 and C.EBREAK; rs2 must be zero
            rd = int(w >> 12 == 9)
            return Transfer(pc, width, w, "c.jalr" if rd else "c.jr", rd, rs1=rs1, offset=0)
    return None


def iter_transfers(code: CodeImage, start: int, stop: int) -> Iterator[Transfer]:
    """Decode jumps. The caller vouches for the start and instruction-only span.

    No CFG, branch feasibility, or register-value resolution (including JALR).
    """
    for pc, width, word in iter_instructions(code, start, stop):
        edge = _decode(pc, width, word)
        if edge is not None:
            yield edge


# The final ret spellings of s2/s4 are excluded: no following address in those
# listings constrains their widths. Neither is one of the incoming witnesses.
_SOURCE_RANGES = (
    (0x84000164, 0x8400018e, "s2:16-28"),
    (0x84004e1c, 0x84004e76, "s5:28-54"),
    (0x84004e76, 0x84004f48, "s4:57-124"),
    (0x84009960, 0x840099b4, "s3:33-62"),
)


@dataclass(frozen=True)
class _Route:
    name: str
    owner: int
    pc: int
    target: int
    mnemonic: str
    rd: int
    source: str
    argument: tuple[int, int] | None = None  # (definition PC, a0 value)
    frame: tuple[int, int] | None = None  # (ra spill PC, ra reload PC)


_PRIMARY = (
    _Route("wrapper_to_builder", 0x84000164, 0x8400016c, 0x84004e76, "jal", 1, "s2:16-20"),
    _Route("getter_8a", 0x84004e76, 0x84004ec8, 0x84005200, "c.jal", 1, "s4:74-82", (0x84004eb0, 0x8a)),
    _Route("getter_12", 0x84004e76, 0x84004eec, 0x84005200, "c.jal", 1, "s4:89-94", (0x84004ede, 0x12)),
    _Route("getter_1d", 0x84004e76, 0x84004f2a, 0x84005200, "c.jal", 1, "s4:114-116", (0x84004f28, 0x1d)),
    _Route("outer_to_reinitializer", 0x84009960, 0x84009992, 0x84004e1c, "jal", 0,
           "s3:33-37,48-52", frame=(0x8400996a, 0x8400998c)),
)
_REINIT = (
    _Route("acquire_a", 0x84004e1c, 0x84004e28, 0x840064b4, "jal", 1, "s5:28-32"),
    _Route("acquire_b", 0x84004e1c, 0x84004e34, 0x840064b4, "jal", 1, "s5:33-35"),
    _Route("release_a", 0x84004e1c, 0x84004e62, 0x8400651c, "jal", 1, "s5:44-49"),
    _Route("release_b_tail", 0x84004e1c, 0x84004e72, 0x8400651c, "jal", 0,
           "s5:28-31,50-54", frame=(0x84004e26, 0x84004e66)),
)

# Encodings derived from the assembly. Check the full a0 setup through the
# instruction before the call; matching just the defining LI could miss a clobber.
_WITNESSES = (
    ("getter_8a_setup", 0x84004eb0,
     "1305a008 17d78fba 2328f7d0 06c6 97d78fba 23a507d0 22c4", "s4:74-80"),
    ("getter_12_setup", 0x84004ede, "4945 97d78fba 239207cc 239c017c", "s4:89-92"),
    ("getter_1d_setup", 0x84004f28, "7545", "s4:114"),
    ("outer_frame_alloc", 0x84009960, "4111", "s3:33"),
    ("outer_ra_spill", 0x8400996a, "06c6", "s3:37"),
    ("outer_tail_epilogue", 0x8400998a, "2244 b240 9244 4101", "s3:48-51"),
    ("reinit_frame_alloc", 0x84004e1c, "4111", "s5:28"),
    ("reinit_ra_spill", 0x84004e26, "06c6", "s5:31"),
    ("reinit_tail_epilogue", 0x84004e66, "b240 17d58fba 130545d3 4101", "s5:50-53"),
)


def _check_route(route: _Route, edge: Transfer | None) -> dict:
    width = 2 if route.mnemonic == "c.jal" else 4
    if edge is None or (edge.mnemonic, edge.width, edge.rd, edge.target) != (
            route.mnemonic, width, route.rd, route.target):
        got = "no decoded jump at that boundary" if edge is None else str(edge.evidence())
        raise EvidenceError(f"{route.name} at {route.pc:#010x}: expected {route.mnemonic} "
                            f"x{route.rd} to {route.target:#010x}; got {got}")
    result = dict(edge.evidence(), name=route.name, owner_entry=route.owner, source=route.source,
                  kind="no-link tail" if route.frame else "direct linked",
                  return_address=edge.link_value if edge.rd == 1 else None)
    if route.argument:
        definition, value = route.argument
        result["argument_on_shown_path"] = dict(register="a0", definition=definition, value=value)
    if route.frame:
        spill, reload = route.frame
        result["tail_ra"] = dict(spill_pc=spill, reload_pc=reload, sp_slot=12,
                                 origin="caller's ra on normal entry and matching frame path")
    return result


def join_routes(code: CodeImage, *, extra_ranges: Iterable[tuple[int, int]] = (),
                expect_sha256: str | None = None) -> dict:
    """Check named sites and list other candidates within declared instruction spans."""
    digest = sha256(code.data).hexdigest()
    if expect_sha256 is not None and (not isinstance(expect_sha256, str) or digest != expect_sha256.lower()):
        raise EvidenceError(f"CODE SHA-256 mismatch (read {digest})")
    ranges = list(_SOURCE_RANGES)
    for lo, hi in extra_ranges:
        code.check_range(lo, hi)
        ranges.append((lo, hi, "caller-declared"))
    ranges.sort()
    for i, (lo, hi, _) in enumerate(ranges):
        code.check_range(lo, hi)
        if i and lo < ranges[i - 1][1]:
            raise EvidenceError(f"overlapping instruction ranges at {lo:#010x}")

    specs = _PRIMARY + _REINIT
    sites = {route.pc for route in specs}
    targets = {route.target for route in _PRIMARY}
    witness_starts = {pc for _, pc, _, _ in _WITNESSES}
    starts, found = set(), {}
    other, indirect = [], []
    for lo, hi, _ in ranges:
        for pc, width, word in iter_instructions(code, lo, hi):
            if pc in witness_starts:
                starts.add(pc)
            edge = _decode(pc, width, word)
            if edge is None:
                continue
            if pc in sites:
                found[pc] = edge
            elif edge.target is None:
                indirect.append(edge.evidence())
            elif edge.target in targets:
                other.append(edge.evidence())

    rows = [_check_route(route, found.get(route.pc)) for route in specs]
    witnesses = []
    for name, pc, hex_bytes, source in _WITNESSES:
        expected = bytes.fromhex(hex_bytes)
        if pc not in starts or code.span(pc, pc + len(expected)) != expected:
            raise EvidenceError(f"context witness {name} at {pc:#010x} does not match CODE")
        witnesses.append(dict(name=name, pc=pc, bytes_le=expected.hex(), source=source))

    return dict(schema="w26-incoming-routes/v1",
                code=dict(base=code.base, size=len(code.data), sha256=digest,
                          sha256_pin_checked=expect_sha256 is not None),
                ranges=[dict(start=lo, end=hi, source=src) for lo, hi, src in ranges],
                routes=rows[:len(_PRIMARY)], reinitializer_context=rows[len(_PRIMARY):],
                byte_witnesses=witnesses, other_direct_to_primary_targets=other,
                unresolved_indirect=indirect,
                scope=dict(all_callers_known=False, reachability="not assessed", execution_performed=False,
                           standalone_public_entries=dict(builder=0x84004e76, reinitializer=0x84004e1c),
                           standalone_call_observed=False, natural_reset_entry="not established"))


def _parse_range(value: str) -> tuple[int, int]:
    try:
        lo, hi = value.split(":")
        return int(lo, 0), int(hi, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("use START:END (end exclusive, 0x prefix for hex)") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("code", type=Path, help="local flat CODE snapshot (not an ELF or live memory)")
    parser.add_argument("--base", type=lambda s: int(s, 0), default=BASE)
    parser.add_argument("--sha256", help="optional already-known digest for CODE")
    parser.add_argument("--range", action="append", type=_parse_range, default=[], dest="ranges",
                        metavar="START:END", help="additional known instruction span, repeatable")
    parser.add_argument("--child", type=Path, help="optionally check a second snapshot at the same base")
    parser.add_argument("--child-sha256", help="optional already-known digest for the second snapshot")
    args = parser.parse_args(argv)
    if args.child_sha256 is not None and args.child is None:
        parser.error("--child-sha256 requires --child")
    try:
        report = join_routes(CodeImage(read_offline(args.code), args.base), extra_ranges=args.ranges,
                             expect_sha256=args.sha256)
        if args.child is not None:
            child = join_routes(CodeImage(read_offline(args.child), args.base), extra_ranges=args.ranges,
                                expect_sha256=args.child_sha256)
            report = dict(parent=report, child=child,
                          scope="same named checks on both snapshots, not equivalence of CODE or behavior")
    except (EvidenceError, OSError) as exc:
        parser.exit(2, f"{parser.prog}: {exc}\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
