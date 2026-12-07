"""Read-only W31 flat CODE ownership verification (standard library only).

Run with W31_PARENT_CODE, W31_CHILD_CODE, W31_SHIPPING_CODE and W30_HERE,
or pass those paths explicitly (see --help). The older PAIR.json files are
read from checkpoint siblings, or from --checkpoints. No W31 receipt format
or independently recorded W31 digest is assumed.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

BASE = 0x84000000
W30_SHA256 = "6104a1fd77b253980a0f69b3ebd1cf4bff7dd159bed9c5f4d88ad906bbfa9e0d"
SHIPPING_SHA256 = "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b"
BUILDER_SHA256 = "5bb6c2b8af01dfcde80c8a78defdd7257f36e84035da6b9bd90512f84ff11ff2"
RX_BODY_SHA256 = "5f200593e372f082263e328a1d887dcff8f03e2d115e1ba5671613473c08c685"
RX_SLICE_SHA256 = "56e806bca3937cdd1f809d482155ae322ea2a34fc96ba4824c19fe99538af37e"

W28 = "2026-12-05-npu-pool-setup"
OWNERS = {
    "2026-12-05-npu-id-return": (".return_hook", ".return_select", ".return_text"),
    "2026-12-05-npu-secondary-return": (".put_hook", ".put_select", ".put_text"),
    "2026-12-05-npu-pool-init": (".hook_regular", ".hook_reset", ".hook_small",
                                ".hook_zero", ".pool_routes", ".pool_text"),
    W28: (".setup_builder", ".setup_leaf", ".setup_routes", ".setup_text"),
    "2026-12-05-npu-bootstrap-delivery": (".cb_ba", ".cb_band0", ".cb_force",
        ".cb_pkt", ".cb_routes", ".cb_text", ".cb_txcheck", ".cb_txpkt"),
}
W28_RANGES = {
    ".setup_builder": (0x84004E76, 212),
    ".setup_leaf": (0x84004CCC, 66),
    ".setup_routes": (0x8405B000, 952),
    ".setup_text": (0x8405B3B8, 82),
}
BUILDER_PC, BUILDER_SIZE = W28_RANGES[".setup_builder"]
ROUTE_PC, ISLAND_SIZE = 0x8405D000, 2048
# c.lw a5,0(s0); c.bnez a5,0x84004f1a / c.beqz a5,0x84004f0e.
SUBSPANS = ((0x84004F0A, bytes.fromhex("1c4099e7")),
            (0x84004F16, bytes.fromhex("1c40fddb")))
RX_ENTRY, RX_HOOK = 0x8405402C, 0x8400F5FE
RX_GEOMETRY = {"entry": RX_ENTRY, "first_fence": RX_ENTRY + 2,
               "owner_store": RX_ENTRY + 6, "second_fence": RX_ENTRY + 8,
               "hook": RX_HOOK, "body_bytes": 16, "slice_bytes": 10}


class VerificationError(ValueError):
    """Missing evidence or a failed static ownership check."""


def _need(condition, message):
    if not condition:
        raise VerificationError(message)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _object(value, label):
    _need(isinstance(value, dict), f"missing or invalid {label}")
    return value


def _span(image, pc, size):
    _need(type(pc) is int and type(size) is int and size > 0
          and BASE <= pc and pc + size <= BASE + len(image),
          f"section range outside flat CODE or invalid: {pc!r}, {size!r}")
    return image[pc - BASE:pc - BASE + size]


def _ordering_pins(ordering, production):
    for key, value in RX_GEOMETRY.items():
        _need(type(ordering.get(key)) is int and ordering[key] == value,
              f"ORDERING {key} mismatch")
    _need(ordering.get("physical") is False and production.get("physical") is False
          and production.get("production_selected") is False,
          "missing offline, non-selection evidence")
    _need(_object(production.get("raw"), "PRODUCTION.raw").get("CODE.bin")
          == SHIPPING_SHA256, "PRODUCTION shipping CODE pin mismatch")
    cohorts = _object(ordering.get("cohorts"), "ORDERING.cohorts")
    for role in ("parent", "child", "selected"):
        cohort = _object(cohorts.get(role), f"ORDERING.cohorts.{role}")
        _need(cohort.get("ordered_body") == RX_BODY_SHA256
              and cohort.get("ordered_slice") == RX_SLICE_SHA256,
              f"ORDERING {role} RX pins mismatch")
    # ORDERING predates W31: its 'child' is our W30 input.
    _need(cohorts["child"].get("code") == W30_SHA256
          and cohorts["selected"].get("code") == SHIPPING_SHA256,
          "ORDERING CODE pins mismatch")
    pins = _object(cohorts["child"].get("prior_sections"), "ORDERING prior_sections")
    _need(pins == cohorts["parent"].get("prior_sections")
          and pins.keys() == OWNERS.keys(), "ORDERING earlier owner coverage mismatch")
    for owner, names in OWNERS.items():
        _need(isinstance(pins[owner], dict) and pins[owner].keys() == set(names),
              f"ORDERING section coverage mismatch: {owner}")
    _need(pins[W28][".setup_builder"] == BUILDER_SHA256, "ORDERING W28 pin mismatch")
    return pins


def _section_table(pair, owner):
    pair = _object(pair, f"{owner} PAIR")
    if owner == W28:
        build = _object(pair.get("build"), "W28 PAIR.build")
        table = _object(build.get("sections"), "W28 PAIR.build.sections")
        _need(set(OWNERS[owner]) <= table.keys(), "missing W28 PAIR sections")
        return table

    # Locate the checked address/length map by its known section labels,
    # not by a guessed outer receipt envelope or by searching CODE for hashes.
    names = set(OWNERS[owner])
    pending, matches = [pair], []
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            if names <= node.keys() and all(isinstance(node[k], (list, dict)) for k in names):
                matches.append(node)
            pending.extend(node.values())
        elif isinstance(node, list):
            pending.extend(node)
    _need(len(matches) == 1, f"missing or ambiguous checked section table: {owner}")
    return matches[0]


def _section_extent(row, label, *, record_required=False):
    if not record_required and isinstance(row, list) and len(row) == 2:
        return row[0], row[1], None
    if isinstance(row, dict) and {"pc", "bytes", "sha256"} <= row.keys():
        _need(isinstance(row["sha256"], str), f"invalid PAIR digest: {label}")
        return row["pc"], row["bytes"], row["sha256"]
    raise VerificationError(f"invalid PAIR section extent: {label}")


def _le(data):
    return int.from_bytes(data, "little")


def _signed(value, bits):
    return (value ^ (1 << (bits - 1))) - (1 << (bits - 1))


def _jal_target(pc, word):
    imm = ((word >> 31) << 20) | (word & 0xFF000)
    imm |= ((word >> 20) & 1) << 11 | ((word >> 21) & 0x3FF) << 1
    return (pc + _signed(imm, 21)) & 0xFFFFFFFF


def _route_jump(pc):
    # The two fixed, halfword-aligned sites are within JAL reach of ROUTE_PC.
    imm = (ROUTE_PC - pc) & 0x1FFFFF
    word = ((imm & 0x100000) << 11) | ((imm & 0x7FE) << 20)
    word |= ((imm & 0x800) << 9) | (imm & 0xFF000) | 0x6F  # rd=x0
    return word.to_bytes(4, "little")


def _builder(before, after):
    _need(len(before) == len(after) == BUILDER_SIZE, "W28 builder extent is not 212 bytes")
    before_sha = _sha(before)
    _need(before_sha == BUILDER_SHA256, "W30 original W28 .setup_builder digest mismatch")
    spans, expected, end = [], bytearray(before), 0
    for pc, native in SUBSPANS:
        offset = pc - BUILDER_PC
        _need(before[offset:offset + 4] == native, f"W28 native decision mismatch at {pc:#x}")
        _need(after[end:offset] == before[end:offset],
              "W31 changed retained W28 .setup_builder bytes")
        replacement = _route_jump(pc)
        _need(after[offset:offset + 4] == replacement,
              f"W31 decision at {pc:#x} is not the exact JAL x0 to {ROUTE_PC:#x}")
        expected[offset:offset + 4] = replacement
        spans.append({"pc": pc, "offset": offset, "bytes": 4, "target": ROUTE_PC})
        end = offset + 4
    _need(after[end:] == before[end:], "W31 changed retained W28 .setup_builder bytes")
    after_sha = _sha(after)
    _need(after_sha == _sha(expected) and after_sha != before_sha, "W31 builder digest mismatch")
    return {"pc": BUILDER_PC, "bytes": BUILDER_SIZE, "retained_bytes": 204,
            "before_w30_sha256": before_sha, "after_w31_sha256": after_sha, "spans": spans}


def _rx_return(tail, pc, label):
    word, half = _le(tail), _le(tail[:2])
    if (word & 0xFFF) == 0x6F:  # JAL x0, direct continuation
        return {"pc": pc, "bytes": 4, "target": _jal_target(pc, word)}
    if word in (0x00008067, 0x00028067):  # JALR x0, 0(ra or alternate link)
        return {"pc": pc, "bytes": 4, "register": (word >> 15) & 31}
    if (half & 0xF07F) == 0x8002 and ((half >> 7) & 31) in (1, 5):
        # The full body pin still covers the two bytes after a compressed return.
        return {"pc": pc, "bytes": 2, "register": (half >> 7) & 31}
    raise VerificationError(f"{label} RX return instruction mismatch")


def _read_rx(image, label):
    body = _span(image, RX_ENTRY, 16)
    body_sha, slice_sha = _sha(body), _sha(body[2:12])
    _need(body_sha == RX_BODY_SHA256, f"{label} RX 16-byte body digest mismatch")
    _need(slice_sha == RX_SLICE_SHA256, f"{label} RX ordered slice digest mismatch")
    lead = _le(body[:2])
    _need(lead != 0 and (lead & 3) != 3
          and not ((lead & 3) == 1 and (lead >> 13) in (1, 5, 6, 7))
          and (lead & 0xF07F) not in (0x8002, 0x9002),
          f"{label} RX entry is not a fall-through 16-bit instruction")
    for offset in (2, 8):
        word = _le(body[offset:offset + 4])
        fm, pred, succ = word >> 28, (word >> 24) & 15, (word >> 20) & 15
        _need((word & 0xFFFFF) == 0x0F and pred and succ
              and (fm == 0 or (fm, pred, succ) == (8, 3, 3)),
              f"{label} RX fence mismatch at {RX_ENTRY + offset:#x}")
    _need((_le(body[6:8]) & 0xE003) in (0xC000, 0xC002),
          f"{label} RX owner store is not a compressed word store")
    ret = _rx_return(body[12:], RX_ENTRY + 12, label)
    if "target" in ret:
        _span(image, ret["target"], 2)
        _need(not RX_ENTRY <= ret["target"] < RX_ENTRY + 16 and ret["target"] != RX_HOOK,
              f"{label} RX return loops back to the publication sequence")

    hook = _span(image, RX_HOOK, 4)
    word = _le(hook)
    if (word & 0x7F) == 0x6F:
        target, link = _jal_target(RX_HOOK, word), (word >> 7) & 31
    else:
        # A statically resolved long jump is also decodable without execution.
        hook = _span(image, RX_HOOK, 8)
        jalr = _le(hook[4:])
        tmp = (word >> 7) & 31
        _need((word & 0x7F) == 0x17 and tmp != 0 and (jalr & 0x707F) == 0x67
              and ((jalr >> 15) & 31) == tmp, f"{label} RX hook is not a direct transfer")
        target = (RX_HOOK + _signed(word & 0xFFFFF000, 32)
                  + _signed(jalr >> 20, 12)) & 0xFFFFFFFE
        link = (jalr >> 7) & 31
    _need(target == RX_ENTRY and link in (0, 1, 5), f"{label} RX hook target/link mismatch")
    return ({"entry": RX_ENTRY, "first_fence": RX_ENTRY + 2, "owner_store": RX_ENTRY + 6,
             "second_fence": RX_ENTRY + 8, "return": ret,
             "hook": {"pc": RX_HOOK, "bytes": len(hook), "target": target, "link_register": link},
             "body_bytes": 16, "body_sha256": body_sha, "slice_sha256": slice_sha}, hook)


def _unchanged_outside_w31(w30, w31):
    _need(_span(w30, ROUTE_PC, ISLAND_SIZE) == bytes(ISLAND_SIZE), "W30 island is not zero")
    _need(_span(w31, ROUTE_PC, ISLAND_SIZE)[:2] != b"\0\0", "W31 route entry is empty")
    end, preserved = BASE, []
    for pc, size in [(pc, len(native)) for pc, native in SUBSPANS] + [(ROUTE_PC, ISLAND_SIZE)]:
        if end < pc:
            _need(_span(w31, end, pc - end) == _span(w30, end, pc - end),
                  f"W31 changed CODE outside the allowed edits in [{end:#x}, {pc:#x})")
            preserved.append({"pc": end, "bytes": pc - end})
        end = pc + size
    limit = BASE + len(w30)
    if end < limit:
        _need(w31[end - BASE:] == w30[end - BASE:], "W31 changed CODE after the allowed island")
        preserved.append({"pc": end, "bytes": limit - end})
    return preserved


def verify_ownership(w30, w31, shipping, *, ordering, production, pairs, w30_sections=None):
    """Verify immutable CODE bytes and checked metadata; return an offline report.

    `pairs` maps the five earlier checkpoint directory names to parsed checked
    PAIR objects. ORDERING supplies the historical section hashes; PAIR supplies
    the coordinates. Optionally pass a checked W30-only section table (same
    extent representations) to enumerate W30 ranges as well. Even without one,
    the complement comparison preserves all W30 CODE outside the fixed edits.
    """
    images = {"w30": w30, "w31": w31, "shipping": shipping}
    for role, image in images.items():
        _need(isinstance(image, bytes) and 0 < len(image) <= (1 << 32) - BASE,
              f"missing or invalid {role} CODE bytes")
    _need(len(w30) == len(w31), "W31 CODE length differs from W30")
    digests = {role: _sha(image) for role, image in images.items()}
    _need(digests["w30"] == W30_SHA256, "W30 CODE pin mismatch")
    _need(digests["shipping"] == SHIPPING_SHA256, "shipping CODE pin mismatch")
    pins = _ordering_pins(_object(ordering, "ORDERING"), _object(production, "PRODUCTION"))
    pairs = _object(pairs, "earlier checked PAIRs")
    tables = [(owner, _section_table(pairs.get(owner), owner), pins[owner]) for owner in OWNERS]
    if w30_sections is not None:
        table = _object(w30_sections, "checked W30-only sections")
        _need(bool(table), "empty checked W30-only sections")
        tables.append(("w30", table, {}))

    preserved, supersession = {}, None
    edits = [(pc, len(native)) for pc, native in SUBSPANS] + [(ROUTE_PC, ISLAND_SIZE)]
    for owner, table, owner_pins in tables:
        rows = preserved[owner] = {}
        for name, row in table.items():
            label = f"{owner}/{name}"
            pc, size, declared = _section_extent(row, label, record_required=owner == W28)
            before, after = _span(w30, pc, size), _span(w31, pc, size)
            if owner == W28 and name in W28_RANGES:
                _need((pc, size) == W28_RANGES[name], f"W28 fixed extent mismatch: {name}")
            actual = _sha(before)
            if name in owner_pins:
                _need(actual == owner_pins[name], f"W30 historical section pin mismatch: {label}")
            if declared is not None:
                _need(actual == declared, f"checked PAIR digest mismatch: {label}")
            if owner == W28 and name == ".setup_builder":
                supersession = _builder(before, after)
            else:
                _need(not any(pc < start + n and start < pc + size for start, n in edits),
                      f"W31 edit overlaps another earlier owned range: {label}")
                _need(after == before, f"W31 changed earlier section: {label}")
                rows[name] = {"pc": pc, "bytes": size, "sha256": actual}
    _need(supersession is not None, "missing explicit W28 .setup_builder supersession")

    rx, hooks = {}, {}
    for role, image in images.items():
        rx[role], hooks[role] = _read_rx(image, role)
    _need(hooks["w31"] == hooks["w30"] == hooks["shipping"], "RX hooks differ across images")
    return {"code_sha256": digests, "w28_setup_builder_supersession": supersession,
            "preserved_sections": preserved, "rx": rx,
            "unchanged_code_ranges": _unchanged_outside_w31(w30, w31),
            "w31_island": {"pc": ROUTE_PC, "bytes": ISLAND_SIZE},
            "physical": False, "production_selected": False}


def _read_json(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            _need(key not in result, f"duplicate JSON key in {path}: {key}")
            result[key] = value
        return result
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for option, env in (("parent-code", "W31_PARENT_CODE"), ("child-code", "W31_CHILD_CODE"),
                        ("shipping-code", "W31_SHIPPING_CODE"), ("w30-here", "W30_HERE")):
        path = os.getenv(env) or None
        parser.add_argument(f"--{option}", type=Path, default=path, required=path is None,
                            help=f"defaults to {env} when set")
    parser.add_argument("--checkpoints", type=Path, help="root holding the older checkpoint directories")
    args = parser.parse_args(argv)
    try:
        here = args.w30_here
        root = args.checkpoints if args.checkpoints is not None else here.resolve().parent
        report = verify_ownership(
            args.parent_code.read_bytes(), args.child_code.read_bytes(), args.shipping_code.read_bytes(),
            ordering=_read_json(here / "ORDERING.json"), production=_read_json(here / "PRODUCTION.json"),
            pairs={owner: _read_json(root / owner / "PAIR.json") for owner in OWNERS})
    except (OSError, UnicodeError, json.JSONDecodeError, VerificationError) as exc:
        print(f"ownership: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
