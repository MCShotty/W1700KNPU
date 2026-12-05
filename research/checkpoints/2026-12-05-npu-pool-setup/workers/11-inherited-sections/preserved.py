"""Offline byte-snapshot verifier for the inherited W28 sections (stdlib only)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from dataclasses import asdict, dataclass

BASE = 0x84000000
LEAF = (0x84004CCC, 0x84004D0E)
BUILDER = (0x84004E76, 0x84004F4A)
WINDOW = (0x8405B000, 0x8405B800)
RX_ORDER = (0x8405402E, 0x84054032, 0x84054034)
HOOKS = (
    ("w28_stand_route", LEAF[0]),
    ("w28_boot_route", 0x84004E78),
    ("w28_small_ptr_route", 0x84004ECA),
    ("w28_small_clear_route", 0x84004EE4),
    ("w28_regular_ptr_route", 0x84004EEE),
    ("w28_finish_route", 0x84004F34),
)
FILLS = (
    ("small", 0x84004ED2, 0x84059000),
    ("regular", 0x84004EF6, 0x840590A0),
    ("zero", 0x84004F1E, 0x84059140),
)
MAX_IMAGE = 8 << 20  # per byte snapshot
MAX_LOCK = 1 << 20
MAX_TRUST = 16 << 10
MAX_SECTIONS = 32


class VerificationError(ValueError):
    """Required input is missing, malformed, mismatched or out of scope."""


@dataclass(frozen=True)
class Loaded:
    code: bytes          # packaged CODE, exact payload extent
    data: bytes          # packaged DATA (not the runtime view)
    rx: bytes            # actual copied CODE snapshot, at BASE
    runtime_data: bytes  # actual loaded DATA snapshot, at checkpoint extent


@dataclass(frozen=True)
class Identity:
    code: str
    data: str
    runtime_data: str


@dataclass(frozen=True)
class Section:
    pc: int
    size: int
    sha256: str


@dataclass(frozen=True)
class W28Trust:
    identity: Identity
    targets: tuple[int, ...]  # in HOOKS order
    sections: tuple[Section, ...]  # exact emitted extents from independent evidence


@dataclass(frozen=True)
class Report:
    standalone_changed: int
    builder_changed: int
    emitted_changed: int


@dataclass(frozen=True)
class _Recorded:
    selected: Identity
    w27: Identity
    lock: str
    inherited: tuple[tuple[str, Section], ...]


# s2/s3: ORDERING.selected is production. PAIR.loader.rows.parent is also
# production, NOT the W26 build parent. Only W27/W28 carry the source hooks below.
_RECORD = _Recorded(
    Identity("3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
             "0d34c8c8107473ef747e31d0eae508bd509bdab2d5fde77657f52ab79ceb17cf",
             "63629ad618cbadad12e7a83d1d10be31574d211f0e370224a3057191c44ab0d6"),
    Identity("6114c8d663a9a7269f5bbbb4b0b4ab2b8bba568954669105448c647bf3041f71",
             "8ff7ea34efd232a858c9e1385553e877179f3e6485dbfcf29f9925cc9fd53f79",
             "3686981540f71074b58d96354a16b319b86817b4e57fabd193cc05d9f541ebf6"),
    "fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105",
    (  # s4 W26, s3 W27, s5 W25; these are loaded PCs, not file offsets.
        ("W26 small hook", Section(0x84004ED2, 4, "a0e2daf9503bc5319f09e72a09a4be7b9cc6e7a092dae77e667d829729cca8eb")),
        ("W26 regular hook", Section(0x84004EF6, 4, "9ee5f8c9b8a2deae611a3f9f08c9739cf6fd58d30ede45f97527828b3bf2d355")),
        ("W26 zero hook", Section(0x84004F1E, 4, "7dc3134822239f261c70a7b17ba81c73699a183014a557191686b0ecd0e66f93")),
        ("W26 .pool_routes", Section(0x84059000, 644, "91dd3685828f81687d846768c913fa45608691c82d2184cd17800948f3120c06")),
        ("W26 .pool_text", Section(0x84059284, 58, "001831d8e6adb3c6344908edc69e8742e57d0b4365eb5c21fb7fed3f2939db73")),
        ("W27 .put_hook", Section(0x84004D22, 4, "8e2b7790fbe84523cb26b01ffb8c145cf4b2ef7702eee08cd7ea766c059152fb")),
        ("W27 .put_select", Section(0x84059800, 28, "c19e86a4a85da1bcf4642ac82794c0656acba74bd6294bff1031550cac17af69")),
        ("W27 .put_text", Section(0x8405981C, 56, "9608a0b8943fb102b9a31fbf630196463490883cb7c5ac3557b08b6caab192c3")),
        ("W25 .return_hook", Section(0x84004BAA, 4, "bb19ddbc71c1b1bf00aff19962cea720678459b3190281d82a42526827c3d69a")),
        ("W25 .return_select", Section(0x84058C00, 24, "4163d21ce65c54b21e69eb1845901c0c709c4809e05975cd56088c84b43f7422")),
        ("W25 .return_text", Section(0x84058C18, 78, "661edaeb9343b72a0adb3eaeb235cd1b298b79ceca22681e8bbcbac000e424ce")),
    ),
)
_W26_SOURCES = (
    ("routes.S", "b408ab4ebe30aa706c23c36151c15666365eafa5e26501e2226761293ce3515c"),
    ("fill.c", "00349bb9d53a14ee21b754f149e35ad80e27a68ab9040f6e034c7d8bf8eebb80"),
    ("pool.ld", "f7f5a9fa18b7f4a68de15f10065edb118fe3560df3751218ddef3b33a9903d9f"),
)


def _require(ok, message):
    if not ok:
        raise VerificationError(message)


def _blob(value, limit, label):
    _require(type(value) is bytes and 0 < len(value) <= limit,
             f"{label}: expected 1..{limit} bytes")
    return value


def _digest(data, expected, label):
    _require(hashlib.sha256(data).hexdigest() == expected, f"{label}: SHA-256 mismatch")


def _hex_digest(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def verify_w26_sources(routes_s: bytes, fill_c: bytes, pool_ld: bytes) -> None:
    """Optional raw W26 source-file checks (separate from loaded section checks)."""
    for (name, expected), raw in zip(_W26_SOURCES, (routes_s, fill_c, pool_ld)):
        _digest(_blob(raw, MAX_LOCK, name), expected, name)


def _validate_trust(pin):
    _require(type(pin) is W28Trust and type(pin.identity) is Identity, "W28 trust: identity")
    identity = pin.identity
    _require(all(_hex_digest(x) for x in (identity.code, identity.data, identity.runtime_data)),
             "W28 trust: expected three lowercase SHA-256 digests")
    sections = pin.sections
    _require(type(sections) is tuple and 0 < len(sections) <= MAX_SECTIONS, "W28 trust: section count")
    for s in sections:
        _require(type(s) is Section and type(s.pc) is int and type(s.size) is int
                 and not s.pc % 2 and WINDOW[0] <= s.pc < WINDOW[1]
                 and 2 <= s.size <= WINDOW[1] - s.pc and _hex_digest(s.sha256),
                 "W28 trust: section outside window, unaligned or malformed")
    sections = sorted(sections, key=lambda s: s.pc)
    _require(all(a.pc + a.size <= b.pc for a, b in zip(sections, sections[1:])),
             "W28 trust: overlapping emitted sections")
    targets = pin.targets
    _require(type(targets) is tuple and len(targets) == len(HOOKS)
             and all(type(t) is int and not t % 2
                     and any(s.pc <= t <= s.pc + s.size - 2 for s in sections) for t in targets)
             and len(set(targets)) == len(HOOKS), "W28 trust: invalid or duplicate route target")
    return sections


def _authenticate(role, loaded, expected):
    _require(type(loaded) is Loaded, f"{role}: expected Loaded")
    code = _blob(loaded.code, MAX_IMAGE, role + " CODE")
    rx = _blob(loaded.rx, MAX_IMAGE, role + " copied RX")
    _require(rx == code, f"{role}: copied RX does not equal requested CODE")
    _digest(rx, expected.code, role + " copied CODE")
    _digest(_blob(loaded.data, MAX_IMAGE, role + " DATA"), expected.data, role + " DATA")
    _digest(_blob(loaded.runtime_data, MAX_IMAGE, role + " runtime DATA"),
            expected.runtime_data, role + " runtime DATA")


def _cut(rx, pc, size, label):
    pos = pc - BASE
    _require(0 <= pos and 0 < size <= len(rx) - pos, f"{label}: truncated at {pc:#010x}")
    return rx[pos:pos + size]


def _section(rx, s, label):
    _digest(_cut(rx, s.pc, s.size, label), s.sha256, label)


def _fence(word):
    # FENCE with nonempty predecessor/successor masks (or FENCE.TSO), not FENCE.I.
    return (word == 0x8330000F or
            ((word & 0xF00FFFFF) == 0x0F and (word & 0x0F000000) and (word & 0x00F00000)))


def _ordering(rx, role):
    first = _cut(rx, RX_ORDER[0], 4, role)
    store = _cut(rx, RX_ORDER[1], 2, role)
    last = _cut(rx, RX_ORDER[2], 4, role)
    _require(_fence(int.from_bytes(first, "little")) and _fence(int.from_bytes(last, "little")),
             f"{role}: RX ordering fence encoding")
    _require((int.from_bytes(store, "little") & 0xE003) in (0xC000, 0xC002),
             f"{role}: RX ordering owner-store encoding")  # C.SW / C.SWSP
    return first + store + last


def _jal_target(raw, pc, label, rd=None):
    word = int.from_bytes(raw, "little")
    _require((word & 0x7F) == 0x6F and (rd is None or (word >> 7) & 31 == rd),
             label + (": expected JAL" if rd is None else f": expected JAL x{rd}"))
    imm = (((word >> 31) & 1) << 20 | ((word >> 21) & 0x3FF) << 1
           | ((word >> 20) & 1) << 11 | ((word >> 12) & 0xFF) << 12)
    return pc + imm - ((1 << 21) if imm & (1 << 20) else 0)


def _count(a, b):
    return sum(x != y for x, y in zip(a, b))


def _check_deltas(old, new, targets, sections):
    _require(len(old) == len(new), "W28: CODE length changed")
    allowed = []
    standalone = builder = emitted = 0
    for (name, pc), target in zip(HOOKS, targets):
        before, after = _cut(old, pc, 4, name), _cut(new, pc, 4, name)
        _require(_jal_target(after, pc, name, rd=0) == target, f"{name}: wrong route target")
        changed = _count(before, after)
        _require(changed > 0, f"{name}: hook not replaced")
        if LEAF[0] <= pc < LEAF[1]:
            standalone += changed
        else:
            builder += changed
        allowed.append((pc, pc + 4))
    for s in sections:
        label = f"W28 emitted section {s.pc:#010x}"
        _section(new, s, label)
        emitted += _count(_cut(old, s.pc, s.size, label), _cut(new, s.pc, s.size, label))
        allowed.append((s.pc, s.pc + s.size))
    _require(emitted > 0, "W28: emitted section bytes did not change")
    # Checking the complement preserves the two stationary ranges except for
    # the exact hook words. It also preserves the gap, skipped native code,
    # the producer contexts, and unclaimed bytes even inside the new window.
    cursor = BASE
    for lo, hi in sorted(allowed) + [(BASE + len(old), BASE + len(old))]:
        a, b = old[cursor - BASE:lo - BASE], new[cursor - BASE:lo - BASE]
        if a != b:
            pc = cursor + next(i for i, (x, y) in enumerate(zip(a, b)) if x != y)
            raise VerificationError(f"unexpected W28 delta at {pc:#010x}")
        cursor = hi
    return Report(standalone, builder, emitted)


def verify(selected: Loaded, w27: Loaded, w28: Loaded, source_lock: bytes, pin: W28Trust) -> Report:
    """Verify three explicitly assigned cohorts. Return only on a complete pass."""
    record = _RECORD
    sections = _validate_trust(pin)
    _digest(_blob(source_lock, MAX_LOCK, "source lock"), record.lock, "source lock")
    _authenticate("selected", selected, record.selected)
    _authenticate("W27", w27, record.w27)
    _authenticate("W28", w28, pin.identity)
    anchor = _ordering(selected.rx, "selected")
    for role, rx in (("W27", w27.rx), ("W28", w28.rx)):
        _require(_ordering(rx, role) == anchor, f"{role}: RX ordering bytes differ from selected")
        for name, pc, target in FILLS:
            label = f"{role}: W26 {name} hook"
            _require(_jal_target(_cut(rx, pc, 4, label), pc, label) == target,
                     f"{label}: wrong fill target")
        for name, s in record.inherited:
            _section(rx, s, f"{role}: {name}")
    return _check_deltas(w27.rx, w28.rx, pin.targets, sections)


def _unique(items):
    result = {}
    for key, value in items:
        _require(key not in result, "W28 trust: duplicate JSON key")
        result[key] = value
    return result


def _fields(obj, keys, label):
    _require(type(obj) is dict and obj.keys() == set(keys), f"W28 trust: invalid {label} fields")


def parse_w28_trust(raw: bytes) -> W28Trust:
    """Read the small, strict JSON trust-input schema described in README.md."""
    _blob(raw, MAX_TRUST, "W28 trust JSON")
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    except VerificationError:
        raise
    except (ValueError, RecursionError):
        raise VerificationError("W28 trust: invalid UTF-8 JSON") from None
    _fields(doc, ("code", "data", "runtime_data", "routes", "sections"), "top-level")
    names = tuple(name for name, _ in HOOKS)
    _fields(doc["routes"], names, "routes")
    rows = doc["sections"]
    _require(type(rows) is list and 0 < len(rows) <= MAX_SECTIONS, "W28 trust: section count")
    for row in rows:
        _fields(row, ("pc", "bytes", "sha256"), "section")
    pin = W28Trust(Identity(doc["code"], doc["data"], doc["runtime_data"]),
                   tuple(doc["routes"][name] for name in names),
                   tuple(Section(r["pc"], r["bytes"], r["sha256"]) for r in rows))
    _validate_trust(pin)
    return pin


def _read_local(path, limit, label):
    try:
        initial = os.stat(path, follow_symlinks=False)
        _require(stat.S_ISREG(initial.st_mode) and 0 < initial.st_size <= limit,
                 f"{label}: expected bounded regular file")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(path, flags), "rb") as src:
            opened = os.fstat(src.fileno())
            _require(stat.S_ISREG(opened.st_mode) and 0 < opened.st_size <= limit,
                     f"{label}: expected bounded regular file")
            return _blob(src.read(limit + 1), limit, label)
    except OSError:
        raise VerificationError(f"{label}: cannot read local file") from None


def main(argv=None) -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    slots = ("CODE", "DATA", "COPIED_RX", "RUNTIME_DATA")
    roles = ("selected", "w27", "w28")
    for role in roles:
        cli.add_argument("--" + role, nargs=4, required=True, metavar=slots)
    cli.add_argument("--source-lock", required=True)
    cli.add_argument("--w28-trust", required=True)
    cli.add_argument("--w26-sources", nargs=3, metavar=("ROUTES.S", "FILL.C", "POOL.LD"))
    args = cli.parse_args(argv)
    try:
        pin = parse_w28_trust(_read_local(args.w28_trust, MAX_TRUST, "W28 trust"))
        lock = _read_local(args.source_lock, MAX_LOCK, "source lock")
        loaded = [Loaded(*(_read_local(path, MAX_IMAGE, f"{role} {slot}")
                           for path, slot in zip(getattr(args, role), slots))) for role in roles]
        result = verify(*loaded, lock, pin)
        if args.w26_sources:
            verify_w26_sources(*(_read_local(path, MAX_LOCK, name)
                                 for path, (name, _) in zip(args.w26_sources, _W26_SOURCES)))
    except VerificationError as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 1
    print(json.dumps({"status": "verified snapshots", **asdict(result)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
