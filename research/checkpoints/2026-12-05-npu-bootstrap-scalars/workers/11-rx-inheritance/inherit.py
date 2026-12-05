"""Read-only W30 RX inheritance check. Run check() with the assigned W30_HERE
and W30_{CHILD,PARENT,SHIPPING}_CODE inputs. The latter are three flat CODE
captures, not interchangeable build labels. The historical anchors below are
from W29, not from the W30 receipt being checked. No firmware is executed,
rebuilt, or written; the result is a local summary, not a receipt schema.

The W25-W28 section extents come from build.sections in the four sibling
PAIR.json reports under W30_HERE.parent. Their inventories and digests must
match the pinned inheritance hashes. We measure those exact windows in the
fixed CODE captures; W29 uses its already pinned PAIR section extents.

PAIR candidate/repeated rows can establish agreement of recorded measurements,
not independence of the producer. An explicitly supplied repeat_code path also
allows bytewise verification of a separately stored repeat. This module does
not measure DATA or runtime events, infer any capture filenames, or exercise
selection, loader refusals, hardware, or the RX path.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from stat import S_ISREG


BASE = 0x84000000  # s1
# Original selected geometry and hashes (s2:68-84).
RX = dict(entry=2214936620, body_bytes=16, hook=2214655486,
          first_fence=2214936622, owner_store=2214936626,
          second_fence=2214936628, slice_bytes=10)
BODY_SHA = "5f200593e372f082263e328a1d887dcff8f03e2d115e1ba5671613473c08c685"
SLICE_SHA = "56e806bca3937cdd1f809d482155ae322ea2a34fc96ba4824c19fe99538af37e"
W29_SHA = "b1db7bdaff2a5ebbee1f2fde60571fc1030878cd58df1eb3d50c1025be177713"
STOCK_RAW = {  # s4:8-12; only CODE is rehashed here
    "CODE.bin": "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
    "DATA.bin": "0d34c8c8107473ef747e31d0eae508bd509bdab2d5fde77657f52ab79ceb17cf",
    "manifest.json": "52d0b81ef8709eec0b7b8990a659ae3c6e0495661ed256e3e5ea199e2daf1f54",
}
EARLIER = {  # s2:8-33 and 40-65; ownership is the exact checkpoint key
    "2026-12-05-npu-id-return": {
        ".return_hook": "bb19ddbc71c1b1bf00aff19962cea720678459b3190281d82a42526827c3d69a",
        ".return_select": "4163d21ce65c54b21e69eb1845901c0c709c4809e05975cd56088c84b43f7422",
        ".return_text": "661edaeb9343b72a0adb3eaeb235cd1b298b79ceca22681e8bbcbac000e424ce",
    },
    "2026-12-05-npu-pool-init": {
        ".hook_regular": "9ee5f8c9b8a2deae611a3f9f08c9739cf6fd58d30ede45f97527828b3bf2d355",
        ".hook_reset": "cff6f566adc3930b15aa25eb8c4851862fe37460c12b6d0e7c739bda1c66ea68",
        ".hook_small": "a0e2daf9503bc5319f09e72a09a4be7b9cc6e7a092dae77e667d829729cca8eb",
        ".hook_zero": "7dc3134822239f261c70a7b17ba81c73699a183014a557191686b0ecd0e66f93",
        ".pool_routes": "91dd3685828f81687d846768c913fa45608691c82d2184cd17800948f3120c06",
        ".pool_text": "001831d8e6adb3c6344908edc69e8742e57d0b4365eb5c21fb7fed3f2939db73",
    },
    "2026-12-05-npu-secondary-return": {
        ".put_hook": "8e2b7790fbe84523cb26b01ffb8c145cf4b2ef7702eee08cd7ea766c059152fb",
        ".put_select": "c19e86a4a85da1bcf4642ac82794c0656acba74bd6294bff1031550cac17af69",
        ".put_text": "9608a0b8943fb102b9a31fbf630196463490883cb7c5ac3557b08b6caab192c3",
    },
    "2026-12-05-npu-pool-setup": {
        ".setup_builder": "5bb6c2b8af01dfcde80c8a78defdd7257f36e84035da6b9bd90512f84ff11ff2",
        ".setup_leaf": "933ed3ef76bb698deeccb68629c8dbf3abc94142a5d19973b11e07ea21fd0720",
        ".setup_routes": "bb138022f75ca7e7c1be16c599b768c8ee880d2db234a92b0f07d8e86b456f29",
        ".setup_text": "1d85d7659b4bc6f81e292fa814a558691f034bf58b0ec5a63ed62dc6303f96c0",
    },
}
W29_OWNER = "2026-12-05-npu-bootstrap-delivery"
W29_SECTIONS = {  # s13:49-90; verify the whole section, not just an entry instruction
    ".cb_ba": (2214657708, 18, "be1f58cfe0dfd446820f52e3b4c8736143cd5cf0e4c50983b36617940770b271"),
    ".cb_band0": (2214657928, 20, "7e1ac81e2866198eec27394267d811ab07ba28d235ebf8bba07ffd0167ddb9ab"),
    ".cb_force": (2214657804, 20, "fbb738eb3179bd16fcfff2bafb575ff726cb8803e28f7c3a571d22715ec93dbf"),
    ".cb_pkt": (2214657726, 18, "98c1886f2f4a2a94cb0ee3d61d1ee3fb8524e3225c065fe042818a2ae161aa0d"),
    ".cb_routes": (2214969344, 132, "1495939aef699df3a192982a4668fe9ad0b597fe0089b26e136bd5d7ee465a79"),
    ".cb_text": (2214969476, 10, "6dc62b9c8ecc762aad394934719f91065d18354e88f90fa6fb24251d26a3b1e8"),
    ".cb_txcheck": (2214656900, 48, "9e2e97cf9069aadde3cfe2c0891873e9eb4c9e1b4f6835ca012181cf7acf9b0b"),
    ".cb_txpkt": (2214656814, 18, "3e4adab5b226d0b9e3b4da02bd4a3b6339dfb587b794d049bbfe1886ca7e98e6"),
}
SCALAR_EDITS = (0x8400DCC2, 0x8400DAD4, 0x8400DAE0, 0x8400DB0A, 0x8400DB0E)  # s1:5-8
SCALAR_ISLAND = (0x8405C800, 0x8405D000)
ROLES = ("child", "parent", "selected")


class InheritanceError(ValueError):
    """Missing or inconsistent local evidence."""


def _require(condition, message):
    if not condition:
        raise InheritanceError(message)


def _object(value, where):
    _require(type(value) is dict, f"{where}: expected an object")
    return value


def _fields(obj, want, where):
    for key, expected in want.items():
        value = obj.get(key)
        _require(type(value) is type(expected) and value == expected,
                 f"{where}.{key}: does not match reference")


def _json(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            _require(key not in result, f"{path.name}: duplicate JSON key {key}")
            result[key] = value
        return result

    return _object(json.loads(path.read_text(encoding="utf-8"),
                              object_pairs_hook=unique), path.name)


@dataclass(frozen=True)
class FlatCode:
    data: bytes
    file_id: tuple[int, int]


@dataclass(frozen=True)
class Inputs:
    ordering: dict
    pair: dict
    production: dict
    images: dict[str, FlatCode]
    repeat: FlatCode | None = None
    earlier_ranges: dict[str, dict[str, tuple[int, int]]] | None = None


def _assigned(name):
    value = os.environ.get(name)
    _require(bool(value), f"missing assigned input {name}")
    return Path(value)


def _read_code(path):
    with path.open("rb") as f:
        st = os.fstat(f.fileno())
        _require(S_ISREG(st.st_mode) and st.st_size > 0, "CODE must be a nonempty regular file")
        data = f.read()
    _require(len(data) == st.st_size, "incomplete CODE read")
    return FlatCode(data, (st.st_dev, st.st_ino))


def _load_predecessor_ranges(w30_here: Path) -> dict:
    ranges = {}
    for owner, pinned in EARLIER.items():
        where = f"{owner}/PAIR.json"
        try:
            pair = _json(w30_here.parent / owner / "PAIR.json")
        except (OSError, ValueError) as exc:
            raise InheritanceError(f"{where}: cannot read report: {exc}") from exc

        build = _object(pair.get("build"), f"{where}.build")
        where += ".build.sections"
        sections = _object(build.get("sections"), where)
        _require(set(sections) == set(pinned), f"{where}: incorrect section inventory")
        ranges[owner] = {}
        for name, digest in pinned.items():
            label = f"{where}[{name!r}]"
            section = _object(sections[name], label)
            _fields(section, {"sha256": digest}, label)
            pc, size = section.get("pc"), section.get("bytes")
            _require(type(pc) is int and type(size) is int and size > 0,
                     f"{label}: invalid PC or extent")
            ranges[owner][name] = (pc, size)
    return ranges


def load_inputs(*, repeat_code=None):
    root = _assigned("W30_HERE")
    return Inputs(
        ordering=_json(root / "ORDERING.json"),
        pair=_json(root / "PAIR.json"),
        production=_json(root / "PRODUCTION.json"),
        earlier_ranges=_load_predecessor_ranges(root),
        images={role: _read_code(_assigned(f"W30_{kind}_CODE"))
                for role, kind in zip(ROLES, ("CHILD", "PARENT", "SHIPPING"))},
        repeat=None if repeat_code is None else _read_code(Path(repeat_code)),
    )


def _window(data, pc, count, where):
    _require(type(pc) is int and type(count) is int and count > 0,
             f"{where}: invalid PC or extent")
    start = pc - BASE
    _require(0 <= start and start % 2 == 0 and start + count <= len(data),
             f"{where}: range outside flat CODE or unaligned")
    return data[start:start + count]


def _rx_bytes(image, role):
    body = _window(image, RX["entry"], RX["body_bytes"], f"{role} full RX body")
    inner = _window(image, RX["first_fence"], RX["slice_bytes"], f"{role} inner RX slice")
    # Validate the observed hook as a direct RV32 JAL, not just a four-byte read.
    hook = _window(image, RX["hook"], 4, f"{role} RX hook")
    word = int.from_bytes(hook, "little")
    imm = ((word >> 31) << 20) | (word & 0xff000) | ((word >> 9) & 0x800) | ((word >> 20) & 0x7fe)
    if imm & (1 << 20):
        imm -= 1 << 21
    _require(word & 0x7f == 0x6f and RX["hook"] + imm == RX["entry"],
             f"{role}: RX hook is not a JAL to the original entry")
    _require(sha256(body).hexdigest() == BODY_SHA, f"{role}: full RX body differs from stock")
    _require(sha256(inner).hexdigest() == SLICE_SHA, f"{role}: inner RX slice differs from stock")
    return body, hook, inner


def _verify_islands(parent, child, stock, ranges):
    _require(ranges is not None, "older layout: missing checked predecessor ranges")
    _require(set(ranges) == set(EARLIER), "older layout: incorrect owner inventory")
    spans = {}
    for owner, sections in EARLIER.items():
        _require(set(ranges[owner]) == set(sections), f"{owner}: incorrect layout inventory")
        spans[owner] = {}
        for name, digest in sections.items():
            pc, size = ranges[owner][name]
            spans[owner][name] = (pc, size, digest)
    spans[W29_OWNER] = W29_SECTIONS
    measured = {}
    for owner, sections in spans.items():
        measured[owner] = {}
        for name, (pc, size, expected) in sections.items():
            label = f"{owner}/{name}"
            original = _window(parent, pc, size, label)
            digest = sha256(original).hexdigest()
            _require(digest == expected, f"{label}: parent section hash mismatch")
            _require(_window(child, pc, size, label) == original, f"{label}: child section changed")
            _require(_window(stock, pc, size, label) != original, f"{label}: section also present in stock")
            measured[owner][name] = dict(pc=pc, bytes=size, sha256=digest)
    return measured


def _check_repeat_records(pair, build, child_code, child_cohort):
    loader = _object(pair.get("loader"), "W30 PAIR.loader")
    _fields(loader, {"production_selected": False}, "W30 PAIR.loader")
    rows = _object(loader.get("rows"), "W30 PAIR.loader.rows")
    data = build.get("data")
    runtime = child_cohort.get("runtime_data")
    for digest in (data, runtime):
        _require(isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest),
                 "W30 recorded child DATA digest missing or malformed")
    # Only the two already recorded successful publications (s3:162-177,242-257).
    expected = dict(code=child_code, copied=child_code, data=data, runtime_data=runtime,
                    checked_pair=True, published=True, exposed=True, result=0, copies=2)
    for case in ("candidate", "repeated"):
        where = f"W30 PAIR.loader.rows.{case}"
        _fields(_object(rows.get(case), where), expected, where)


def verify(inputs: Inputs, *, earlier_ranges=None) -> dict:
    """Compare pre-existing evidence, using the loaded predecessor map by default.

    Explicit ranges for in-memory checks must agree with the map if loaded.
    """
    _require(set(inputs.images) == set(ROLES), "need exactly child, parent and shipping CODE")
    identities = {image.file_id for image in inputs.images.values()}
    _require(len(identities) == 3, "the primary CODE inputs must be distinct files")
    flat = {role: image.data for role, image in inputs.images.items()}
    _require(len({len(image) for image in flat.values()}) == 1, "flat CODE extents differ")
    digests = {role: sha256(image).hexdigest() for role, image in flat.items()}
    _fields(digests, {"parent": W29_SHA, "selected": STOCK_RAW["CODE.bin"]}, "actual CODE")
    _require(len(set(digests.values())) == 3, "expected three distinct fixed CODE images")
    if inputs.repeat is not None:
        _require(inputs.repeat.file_id not in identities, "repeat CODE aliases a primary input")
        _require(inputs.repeat.data == flat["child"], "repeat CODE is not byte-identical to child")

    _fields(inputs.production, dict(physical=False, production_selected=False,
                                    components=23, linked_tests=25, raw=STOCK_RAW), "W30 PRODUCTION")
    _fields(inputs.pair, dict(physical=False, production_selected=False), "W30 PAIR")
    build = _object(inputs.pair.get("build"), "W30 PAIR.build")
    _fields(build, dict(code=digests["child"], parent_code=digests["parent"]), "W30 PAIR.build")
    _fields(inputs.ordering, dict(RX, physical=False), "W30 ORDERING")
    cohorts = _object(inputs.ordering.get("cohorts"), "W30 ORDERING.cohorts")
    _require(set(cohorts) == set(ROLES), "W30 ORDERING.cohorts: incorrect inventory")
    inherited = dict(EARLIER)
    inherited[W29_OWNER] = {name: spec[2] for name, spec in W29_SECTIONS.items()}
    for role in ROLES:
        where = f"W30 ORDERING.cohorts.{role}"
        _fields(_object(cohorts[role], where),
                dict(code=digests[role], ordered_body=BODY_SHA, ordered_slice=SLICE_SHA,
                     prior_sections={} if role == "selected" else inherited), where)
    _check_repeat_records(inputs.pair, build, digests["child"], cohorts["child"])

    child, parent, stock = (flat[role] for role in ROLES)
    reference = _rx_bytes(stock, "selected")
    for role in ("parent", "child"):
        _require(_rx_bytes(flat[role], role) == reference, f"{role}: original RX hook/body/slice changed")
    # The only allowed W30 delta is at the fixed scalar edits and reservation.
    allowed = [(pc, pc + 4) for pc in SCALAR_EDITS] + [SCALAR_ISLAND]
    delta = 0
    for pc, (old, new) in enumerate(zip(parent, child), BASE):
        if old != new:
            _require(any(lo <= pc < hi for lo, hi in allowed), "CODE delta outside fixed W30 ranges")
            delta += 1
    _fields(build, {"different_code_bytes": delta}, "W30 PAIR.build")
    ranges = inputs.earlier_ranges if earlier_ranges is None else earlier_ranges
    islands = _verify_islands(parent, child, stock, ranges)
    _require(inputs.earlier_ranges is None or ranges == inputs.earlier_ranges,
             "older layout: supplied ranges disagree with sibling PAIR sections")
    return {
        "image_sha256": digests,
        "code_bytes": len(stock),
        "rx": dict(RX, hook_bytes=len(reference[1]),
                   body_sha256=sha256(reference[0]).hexdigest(),
                   hook_sha256=sha256(reference[1]).hexdigest(),
                   slice_sha256=sha256(reference[2]).hexdigest()),
        "inherited_islands": islands,
        "changed_child_bytes": delta,
        "shipping_code_sha256": digests["selected"],
        "repeat": dict(recorded_code_sha256=digests["child"],
                       separate_code_file_checked=inputs.repeat is not None),
    }


def check(*, repeat_code=None, earlier_ranges=None) -> dict:
    """Read the assigned files afresh and return a deterministic local summary."""
    return verify(load_inputs(repeat_code=repeat_code), earlier_ranges=earlier_ranges)
