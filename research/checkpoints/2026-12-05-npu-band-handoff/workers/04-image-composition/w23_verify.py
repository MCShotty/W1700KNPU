"""Read-only verifier for the two recorded W23 overlays and the W22/TX7 roots."""
import argparse
from dataclasses import asdict, dataclass
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import struct


BASE, MASK = 0x84000000, 0xffffffff
RX, RX_END = 0x84009da4, 0x84009fc8
POP, POP_END = 0x84004c16, 0x84004ccc
POP_SITE, POP_LINK = 0x84009e74, 0x84009e78
FORWARD_SITE, BATCH_SITE, PARTIAL_SITE = 0x84009eb6, 0x84009f58, 0x84009f9e
OLD_FORWARD, OLD_PUBLISH = 0x8400f1ea, 0x8400f1b4
PUBLISH_WINDOW = (0x84057200, 0x84057400)
FORWARD_WINDOW = (0x84057400, 0x84058000)
CORE2_GATES = {0x8400ec7e: 0x84045744, 0x8400ecc2: 0x84045878, 0x8400ece6: 0x840459a4}
STARTUP_GATE = 0x8400e37a  # s3: separate selected startup guard
HEADER_PROBE = (0x84056000, 0x84056100)
HEADER_END = 0x840561be  # s2: end of rejected reservation

W22_CODE_SHA = "e9ca8ede0b929cd86617392c7fcecf0fddebf25596352abc0682759168069d54"
W22_DATA_SHA = "136cc1902a30ada20774778e4c531d61b9e9e6c33ab117f4ef15545da9232325"
TX7_CODE_SHA = "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b"
POP_SHA = "09ee685408d9d21cdadfcfe40d7c7c6555f9e79c2489004a051761ae2953773b"
RX_SHA = "efa6050378dcba45d1eadd91b63a65f3de449177ce9d20c164c691688e5d0670"
STARTUP_POP_SHA = "c204ef9345e3593a2e0f1599274c2ca2213b23f71c4c6e3dce8e3decbce4fbf2"


class VerificationError(ValueError):
    """Evidence was missing, malformed or inconsistent with the contract."""


def need(ok, message):
    if not ok:
        raise VerificationError(message)


def digest(data):
    return sha256(data).hexdigest()


def check_sha(pin, label):
    need(isinstance(pin, str) and re.fullmatch(r"[0-9a-f]{64}", pin),
         f"{label}: explicit lowercase SHA-256 required")


def pinned(data, pin, label):
    check_sha(pin, label)
    need(isinstance(data, bytes), f"{label}: immutable file bytes required")
    need(digest(data) == pin, f"{label}: whole-file SHA-256 mismatch")


@dataclass(frozen=True)
class Pins:
    code: str
    data: str
    elf: str

    def __post_init__(self):
        for label, pin in (("CODE", self.code), ("raw DATA", self.data), ("ELF", self.elf)):
            check_sha(pin, label)


# Historical observed test inputs. These are never implicit candidate pins.
PUBLICATION_RECEIPT = Pins(
    "58deefd74ad32a6773f271649ba55783431b2a318dd6fe264c464e0419706360",
    "04f5b19f05e4681ed90f0dc77ab4fe615a24082541d74bbaff1b908f5a8b68e0",
    "63d573073f8d3153f5c4d47698dcd7eb2ec5f01a10357e126b3fa811d4d8420a",
)
FULL_RECEIPT = Pins(
    "55b5e9ad759c7b4b0b8af32e8ff560b41c0726207d06614baf92d5c4c13500ac",
    "b7306eda09ed97eeeeaa40b52bc6790bf682e5595d87e6c7521a85df2a467125",
    "f9aceb0bcd40b19afa9bb52a0ad98f3bba58cdec3144f35fc8863dc040eaf62e",
)


@dataclass(frozen=True)
class Candidate:
    code: bytes
    data: bytes
    elf: bytes
    pins: Pins

    def check_pins(self, label):
        need(isinstance(self.pins, Pins), f"{label}: explicit candidate pins required")
        pinned(self.code, self.pins.code, f"{label} CODE")
        pinned(self.data, self.pins.data, f"{label} raw DATA")
        pinned(self.elf, self.pins.elf, f"{label} ELF")


@dataclass(frozen=True)
class Call:
    rd: int
    target: int
    link: int


def signed(n, bits):
    sign = 1 << (bits - 1)
    return (n ^ sign) - sign


def decode_jal(insn, pc):
    """Decode exactly one little-endian RV32 JAL; `link` is fall-through PC."""
    need(type(pc) is int and 0 <= pc <= MASK and pc % 2 == 0, "unaligned/invalid JAL PC")
    need(isinstance(insn, bytes) and len(insn) == 4, "JAL requires exactly four bytes")
    w = int.from_bytes(insn, "little")
    need(w & 0x7f == 0x6f, f"not a 32-bit JAL at {pc:#010x}")
    # imm[20|10:1|11|19:12] is stored in instruction bits [31|30:21|20|19:12].
    imm = ((w >> 31) << 20) | ((w >> 20) & 0x7fe) | ((w >> 9) & 0x800) | (w & 0xff000)
    return Call((w >> 7) & 31, (pc + signed(imm, 21)) & MASK, (pc + 4) & MASK)


def region(code, lo, hi):
    need(BASE <= lo <= hi <= BASE + len(code), f"CODE range out of bounds [{lo:#x}, {hi:#x})")
    return code[lo - BASE:hi - BASE]


def instruction_size(code, pc):
    need(pc % 2 == 0, f"unaligned instruction PC {pc:#x}")
    h = int.from_bytes(region(code, pc, pc + 2), "little")
    if h & 3 != 3:
        return 2
    need(h & 0x1f != 0x1f, f"unsupported instruction length at {pc:#x}")
    region(code, pc, pc + 4)
    return 4


def jal_at(code, pc, dest, link):
    raw = region(code, pc, pc + 4)
    got = decode_jal(raw, pc)
    need(got == Call(1, dest, link), f"wrong JAL ra target/link at {pc:#010x}: {got}")
    return dict(pc=pc, size=4, rd=got.rd, target=got.target, link=got.link)


# Site, native destination, true return PC, raw bytes from the host's pinned baseline.
NATIVE = (
    (FORWARD_SITE, OLD_FORWARD, 0x84009eba, "ef504033"),
    (BATCH_SITE, OLD_PUBLISH, 0x84009f5c, "ef50c025"),
    (PARTIAL_SITE, OLD_PUBLISH, 0x84009fa2, "ef506021"),
    (POP_SITE, POP, POP_LINK, "efa03fda"),
)


def compressed_at(code, pc):
    h = int.from_bytes(region(code, pc, pc + 2), "little")
    if h & 0xe003 == 0x4001:
        return ("c.li", (h >> 7) & 31, signed(((h >> 7) & 32) | ((h >> 2) & 31), 6))
    if h & 0xe003 == 0xa001:
        imm = (((h >> 12) & 1) << 11 | ((h >> 11) & 1) << 4 | ((h >> 9) & 3) << 8
               | ((h >> 8) & 1) << 10 | ((h >> 7) & 1) << 6 | ((h >> 6) & 1) << 7
               | ((h >> 3) & 7) << 1 | ((h >> 2) & 1) << 5)
        return ("c.j", (pc + signed(imm, 12)) & MASK)
    raise VerificationError(f"unexpected continuation instruction at {pc:#010x}")


def normal_calls(code, redirects=None):
    """Attest instruction boundaries, JALs and the four native continuations."""
    redirects = {} if redirects is None else redirects
    pc, boundaries = RX, set()
    while pc < RX_END:
        boundaries.add(pc)
        pc += instruction_size(code, pc)
    need(pc == RX_END, "bad 9da4 instruction extent")
    next_ops = (("c.li", 14, -1), ("c.li", 15, 1), ("c.j", 0x84009ee6), ("c.li", 12, -1))
    report = []
    for (site, original, link, word), next_op in zip(NATIVE, next_ops):
        need(site in boundaries and link in boundaries, f"not an instruction boundary at {site:#x}")
        if site not in redirects:
            need(region(code, site, site + 4) == bytes.fromhex(word), f"native JAL bytes changed at {site:#x}")
        row = jal_at(code, site, redirects.get(site, original), link)
        need(compressed_at(code, link) == next_op, f"wrong continuation at {link:#010x}")
        row['original'] = original
        report.append(row)
    return report


def ret_at(code, pc):
    raw = region(code, pc, pc + instruction_size(code, pc))
    need(raw in (b"\x82\x80", b"\x67\x80\x00\x00"), f"not a return via x1 at {pc:#010x}")


def gate_ranges(code):
    for pc, target in CORE2_GATES.items():
        jump = decode_jal(region(code, pc, pc + 4), pc)
        need(jump.rd == 0 and jump.target == target, f'not the selected no-link core-2 gate at {pc:#x}')
    return [(pc, pc + 4) for pc in CORE2_GATES]


def verify_baselines(w22, tx7):
    """Use actual, independently pinned W22 and selected TX7 CODE, not disassembly text."""
    pinned(w22, W22_CODE_SHA, "W22 parent CODE")
    pinned(tx7, TX7_CODE_SHA, "TX7 production reference CODE")
    w22_calls, tx7_calls = normal_calls(w22), normal_calls(tx7)
    pinned(region(w22, RX, RX_END), RX_SHA, "W22 ordinary caller extent")
    pinned(region(w22, POP, POP_END), POP_SHA, "W22 original ID-pop extent")
    for label, code in (("W22", w22), ("TX7", tx7)):
        need(region(code, POP, POP + 4) == bytes.fromhex("732640f1"), f"{label}: original pop entry changed")
        for pc in (0x84004cb2, 0x84004cca, 0x84009f12):
            ret_at(code, pc)
    # W22's startup-only route is different from its still-native runtime pop.
    setup, site, target = 0x84055bf2, 0x84055c32, 0x84057000
    need(int.from_bytes(region(w22, setup, setup + 4), "little") == (target | 25 << 7 | 0x37),
         "wrong W22 startup LUI s9")
    h = int.from_bytes(region(w22, site, site + 2), "little")
    need(h & 0xf07f == 0x9002 and (h >> 7) & 31 == 25, "wrong W22 startup C.JALR s9")
    pinned(region(w22, target, target + 144), STARTUP_POP_SHA, "W22 startup-only helper")
    tx7_startup = jal_at(tx7, 0x8400a0e0, POP, 0x8400a0e4)
    checks = []
    for lo, hi in gate_ranges(tx7) + [(STARTUP_GATE, STARTUP_GATE + 4)]:
        # Compare selected bytes, not opcodes copied from the retail listing.
        original = region(tx7, lo, hi)
        need(region(w22, lo, hi) == original, f"W22 differs from selected gate at {lo:#010x}")
        checks.append(dict(start=lo, end=hi, sha256=digest(original), target=decode_jal(original, lo).target))
    return dict(w22_code=W22_CODE_SHA, tx7_code=TX7_CODE_SHA, w22_calls=w22_calls, tx7_calls=tx7_calls,
                selected_core2_gate_hooks=checks[:3], selected_startup_gate=checks[3],
                w22_startup=dict(setup=setup, pc=site, target=target, link=site + 2), tx7_startup=tx7_startup,
                original_pop=dict(start=POP, end=POP_END, sha256=POP_SHA, return_pcs=[0x84004cb2, 0x84004cca]))


def overlap(a, b):
    return a[0] < b[1] and b[0] < a[1]


def _unique_keys(pairs):
    out = {}
    for key, val in pairs:
        need(key not in out, f"manifest duplicate key {key!r}")
        out[key] = val
    return out


def reservations(raw, manifest_sha256=None):
    """Read the selected raw manifest contract used by s3 (end-exclusive ranges)."""
    need(isinstance(raw, bytes), "selected manifest file bytes required")
    if manifest_sha256 is not None:
        pinned(raw, manifest_sha256, "selected manifest")
    try:
        m = json.loads(raw, object_pairs_hook=_unique_keys)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise VerificationError("invalid selected manifest JSON") from exc
    need(isinstance(m, dict) and isinstance(m.get('memory_layout'), dict), "missing manifest memory_layout")
    sections, occupied = m.get('sections'), m['memory_layout'].get('occupied')
    need(isinstance(sections, list) and isinstance(occupied, list), "missing reservation lists in selected manifest")
    records = []
    for row in sections + occupied:
        need(isinstance(row, dict), "invalid manifest reservation record")
        lo, hi = row.get('start'), row.get('end')
        need(type(lo) is int and type(hi) is int and 0 <= lo <= hi <= MASK + 1,
             "invalid manifest address range")
        if lo != hi:
            records.append(((lo, hi), row.get('component')))
    headers = [(r, c) for r, c in records if overlap(r, HEADER_PROBE)]
    need(any(c == 'headers' for _, c in headers) and max(r[1] for r, _ in headers) == HEADER_END,
         "selected manifest is missing the recorded rejected header reservation")
    return tuple(r for r, _ in records)


def free_window(code, bounds, occupied):
    lo, hi = bounds
    need(not any(overlap(bounds, r) for r in occupied), f"reserved W23 window [{lo:#x}, {hi:#x})")
    need(not any(region(code, lo, hi)), f"nonzero parent W23 window [{lo:#x}, {hi:#x})")


def descriptor_slot(w22_data):
    # s3: this raw field is at DESCRIPTOR_OFFSET + 64. Locate it only in the
    # whole-file pinned W22 DATA; do not scan a candidate for a substitute slot.
    pinned(w22_data, W22_DATA_SHA, "W22 parent raw DATA")
    needle = bytes.fromhex(W22_CODE_SHA)
    pos = w22_data.find(needle)
    need(pos >= 64 and w22_data.find(needle, pos + 1) == -1, "missing/ambiguous W22 descriptor CODE SHA field")
    return pos


def check_data(old, new, old_code, new_code, slot):
    end = slot + 32
    need(end <= len(old) == len(new), "raw DATA length changed")
    need(old[slot:end] == bytes.fromhex(old_code), "parent raw DATA lacks its CODE SHA at the W22 field")
    need(new[slot:end] == bytes.fromhex(new_code), "new raw DATA lacks its CODE SHA at the W22 field")
    need(old[:slot] == new[:slot] and old[end:] == new[end:], "non-digest raw DATA bytes changed")


@dataclass(frozen=True)
class Section:
    name: str
    pc: int
    size: int
    sha: str
    role: str
    window: tuple = ()

    @property
    def bounds(self):
        return (self.pc, self.pc + self.size)


# Section-level qualification from the build receipts (s9, s10). The two
# stationary sections are evidence of retained bytes, NOT write permissions.
PUB_SECTIONS = (
    Section('.band_batch_call', BATCH_SITE, 4, '1fe6bc2246e32fd94e12f62b31064deb6b44f2cac0787f44f5d1639eb3abbdbf', 'call'),
    Section('.band_partial_call', PARTIAL_SITE, 4, '68e2f2da52c0644d1127afd3e7a1244a12d92a5f4c99dc5aa0a0a2e917b2db9a', 'call'),
    Section('.band_publish', PUBLISH_WINDOW[0], 48, '55fd8ef517d81ace825169f8dc2a8b3bb4189558a692bdc0fd2c0c5b6112058c', 'text', PUBLISH_WINDOW),
    Section('.band_record', 0x8400f386, 94, '2190026e49d84e4a9aacef5bef00691c9ad2237638b4215ff3bf4c40ffa48c6c', 'stationary'),
    Section('.band_special', 0x8400f508, 8, 'dbda1fea90fc93c6413d5a6607b28e2337963425df744cdfcf0f78ce3f4d2c0a', 'stationary'),
)
FULL_SECTIONS = (
    Section('.forward_call', FORWARD_SITE, 4, 'db0f81c817841e6f94e8990896bd9b05ffb60d52ccb2188db67a749121cc1e02', 'call'),
    Section('.forward_text', FORWARD_WINDOW[0], 514, '731638c0390dbcb90779d3ebf1a59b2260e9e1fb07f4597f3365e32b679fb3ae', 'text', FORWARD_WINDOW),
    Section('.forward_constants', 0x84057604, 56, '1f2b3613bbfd229818df17b36a58f4509d5e508d81a9e654d02b1e2eb0ec3793', 'constants', FORWARD_WINDOW),
)
PUB_REDIRECTS = {BATCH_SITE: PUBLISH_WINDOW[0], PARTIAL_SITE: PUBLISH_WINDOW[0]}
FULL_REDIRECTS = {**PUB_REDIRECTS, FORWARD_SITE: FORWARD_WINDOW[0]}


def overlay_sections(raw, contract):
    from elftools.common.exceptions import ELFError
    from elftools.elf.elffile import ELFFile

    expected = {s.name: s for s in contract}
    found, file_ranges = {}, []
    try:
        elf = ELFFile(BytesIO(raw))
        need((elf.elfclass, elf.little_endian, elf['e_machine'], elf['e_type']) ==
             (32, True, 'EM_RISCV', 'ET_EXEC'), "expected linked little-endian RV32 ELF")
        for sec in elf.iter_sections():
            flags, n = sec['sh_flags'], sec['sh_size']
            if not flags & 2 or not n:
                continue
            name = sec.name
            need(name in expected and name not in found, f"unexpected/duplicate allocatable ELF section {name!r}")
            spec = expected[name]
            need(sec['sh_type'] == 'SHT_PROGBITS' and not flags & ~(2 | 4 | 0x10 | 0x20),
                 f"not file-backed read-only ELF bytes: {name}")
            if spec.role in ('text', 'constants'):
                need(bool(flags & 4) == (spec.role == 'text'), f"wrong execute flag for {name}")
            need((sec['sh_addr'], n) == (spec.pc, spec.size), f"wrong ELF address/extent for {name}")
            off = sec['sh_offset']
            file_span = (off, off + n)
            need(elf['e_ehsize'] <= off and off + n <= len(raw) and
                 not any(overlap(file_span, r) for r in file_ranges), f"invalid/aliased ELF file extent for {name}")
            data = raw[off:off + n]
            pinned(data, spec.sha, f"qualified ELF section {name}")
            found[name] = data
            file_ranges.append(file_span)
    except (ELFError, struct.error, IndexError, UnicodeError, OverflowError) as exc:
        raise VerificationError("malformed overlay ELF") from exc
    need(found.keys() == expected.keys(), "missing allocatable sections in overlay ELF")
    return found


def unchanged_intervals(old, new, edits):
    """Check ALL bytes outside the exact edit extents, including alignment gaps."""
    end = BASE + len(old)
    need(len(old) == len(new), "CODE length changed")
    cursor = BASE
    unchanged = []
    for lo, hi in [*sorted(edits), (end, end)]:
        need(cursor <= lo <= hi <= end and (lo < hi or lo == end), "overlapping/out-of-range edits")
        if cursor < lo:
            data = region(old, cursor, lo)
            need(data == region(new, cursor, lo), f"unexpected CODE change in [{cursor:#010x}, {lo:#010x})")
            unchanged.append(dict(start=cursor, end=lo, sha256=digest(data)))
        cursor = hi
    return unchanged


def preserved_guards(root, child):
    guards = [
        ('runtime-original-pop-call/link', POP_SITE, POP_LINK + 2),
        ('original-id-pop', POP, POP_END),
        ('old-band-entry-and-record-neighborhood', OLD_PUBLISH, 0x8400f510),
        ('w22-startup-pop-setup', 0x84055bf2, 0x84055bf6),
        ('w22-startup-pop-edge', 0x84055c32, 0x84055c34),
        ('w22-startup-only-pop', 0x84057000, 0x84057090),
        ('selected-startup-gate', STARTUP_GATE, STARTUP_GATE + 4),
    ] + [(f'core2-check-{i}', lo, hi) for i, (lo, hi) in enumerate(gate_ranges(root), 1)]
    report = {}
    for name, lo, hi in guards:
        b = region(root, lo, hi)
        need(b == region(child, lo, hi), f"protected CODE changed: {name}")
        report[name] = dict(start=lo, end=hi, sha256=digest(b))
    return report


def _stage(label, before, before_data, candidate, slot, contract, redirects):
    need(isinstance(candidate, Candidate), f"missing {label} candidate")
    candidate.check_pins(label)
    old_sha = digest(before)
    check_data(before_data, candidate.data, old_sha, candidate.pins.code, slot)
    need(len(before) == len(candidate.code), "CODE length changed")
    calls = normal_calls(candidate.code, redirects)
    linked = overlay_sections(candidate.elf, contract)
    edits, sections = [], []
    for spec in contract:
        lo, hi = spec.bounds
        body = linked[spec.name]
        old = region(before, lo, hi)
        need(region(candidate.code, lo, hi) == body, f"ELF/CODE bytes diverge for {spec.name}")
        if spec.role == 'stationary':
            need(body == old, f"stationary section {spec.name} differs from its parent")
        else:
            need(body != old, f"missing edit for {spec.name}")
            if spec.window:
                need(spec.window[0] <= lo < hi <= spec.window[1] and not any(old),
                     f"invalid placement for {spec.name}")
            edits.append((lo, hi))
        sections.append(dict(name=spec.name, start=lo, end=hi, role=spec.role, sha256=spec.sha))
    keep = unchanged_intervals(before, candidate.code, edits)
    return edits, dict(stage=label, parent_code=old_sha, parent_data=digest(before_data),
                       candidate=asdict(candidate.pins), calls=calls, sections=sections, unchanged=keep,
                       changed_call_sites=sorted(s.pc for s in contract if s.role == 'call'))


def verify_candidate(mode, *, parent_code, parent_data, tx7_code, manifest, candidate,
                     publication=None, manifest_sha256=None):
    """Verify one of two distinct contracts against pinned W22 and selected TX7.

    `candidate` and (only in full mode) `publication` are Candidate objects
    with caller-supplied whole-file hashes. All other inputs are file bytes.
    In full mode the recorded publication stage must verify independently.
    """
    need(mode in ('publication', 'full'), "mode must be publication or full")
    need((mode == 'full' and isinstance(publication, Candidate)) or
         (mode == 'publication' and publication is None), "full requires publication evidence; publication forbids it")
    baseline = verify_baselines(parent_code, tx7_code)
    slot = descriptor_slot(parent_data)
    occupied = reservations(manifest, manifest_sha256)
    for bounds in (PUBLISH_WINDOW, FORWARD_WINDOW):
        free_window(parent_code, bounds, occupied)
    if mode == 'publication':
        edits, stage = _stage('publication', parent_code, parent_data, candidate, slot, PUB_SECTIONS, PUB_REDIRECTS)
        stages, redirects, windows = [stage], PUB_REDIRECTS, [PUBLISH_WINDOW]
        keep = stage['unchanged']
    else:
        pub_edits, pub = _stage('publication', parent_code, parent_data, publication, slot, PUB_SECTIONS, PUB_REDIRECTS)
        pinned(publication.code, PUBLICATION_RECEIPT.code, "full direct parent CODE")
        pinned(publication.data, PUBLICATION_RECEIPT.data, "full direct parent raw DATA")
        free_window(publication.code, FORWARD_WINDOW, occupied)
        forward_edits, forward = _stage('full', publication.code, publication.data, candidate, slot,
                                         FULL_SECTIONS, FULL_REDIRECTS)
        stages, redirects, windows = [pub, forward], FULL_REDIRECTS, [PUBLISH_WINDOW, FORWARD_WINDOW]
        edits = pub_edits + forward_edits
        keep = unchanged_intervals(parent_code, candidate.code, edits)
        check_data(parent_data, candidate.data, W22_CODE_SHA, candidate.pins.code, slot)
    return dict(mode=mode, production_selected=False, physical=False, evidence='static image composition',
                baseline=baseline, stages=stages, changed_call_sites=sorted(redirects),
                new_windows=windows, edits=sorted(edits), unchanged_from_w22=keep,
                retained=preserved_guards(parent_code, candidate.code), raw_data_code_sha_offset=slot,
                manifest_sha256=digest(manifest), manifest_pin_checked=(manifest_sha256 is not None))


def local_input(name):
    value = os.environ.get(name)
    need(value, f"set {name} to the required local file")
    path = Path(value)
    if name == 'W23_MANIFEST' and path.is_dir():
        path = path / 'manifest.json'
    try:
        need(path.is_file(), f"{name}: expected a local regular file")
        return path.read_bytes()
    except OSError as exc:
        raise VerificationError(f"cannot read required local input {name}") from exc


def local_candidate(prefix, pins):
    return Candidate(local_input(prefix), local_input(prefix + '_DATA'), local_input(prefix + '_ELF'), pins)


def _add_pins(parser, prefix=''):
    for blob in ('code', 'data', 'elf'):
        parser.add_argument(f'--{prefix}{blob}-sha256', required=True)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    modes = p.add_subparsers(dest='mode', required=True)
    modes.add_parser('baseline', help='verify W22 and TX7 raw CODE only')
    for name in ('publication', 'full'):
        sub = modes.add_parser(name)
        _add_pins(sub)
        sub.add_argument('--manifest-sha256')
        if name == 'full':
            _add_pins(sub, 'publisher-')
    args = p.parse_args(argv)
    try:
        w22, tx7 = local_input('W23_PARENT'), local_input('W23_TX7')
        if args.mode == 'baseline':
            result = verify_baselines(w22, tx7)
        else:
            pins = Pins(args.code_sha256, args.data_sha256, args.elf_sha256)
            publication = None
            if args.mode == 'full':
                publication = local_candidate('W23_CHILD', Pins(args.publisher_code_sha256, args.publisher_data_sha256,
                                                               args.publisher_elf_sha256))
            candidate = local_candidate('W23_CHILD' if args.mode == 'publication' else 'W23_FULL', pins)
            result = verify_candidate(args.mode, parent_code=w22, parent_data=local_input('W23_PARENT_DATA'),
                                      tx7_code=tx7, manifest=local_input('W23_MANIFEST'), candidate=candidate,
                                      publication=publication, manifest_sha256=args.manifest_sha256)
    except VerificationError as exc:
        p.error(str(exc))
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
