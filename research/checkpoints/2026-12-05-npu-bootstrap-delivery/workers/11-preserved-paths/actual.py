#!/usr/bin/env python3
"""Static W29 preservation check on three read-only, flat CODE images."""

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path


BASE = 0x84000000
ENTRY, HOOK = 2214936620, 2214655486  # s3:76-79
BODY_BYTES, SLICE_BYTES = 16, 10
BODY_SHA = "5f200593e372f082263e328a1d887dcff8f03e2d115e1ba5671613473c08c685"
SLICE_SHA = "56e806bca3937cdd1f809d482155ae322ea2a34fc96ba4824c19fe99538af37e"
PAIR_SHA = "d636dac326ed37f108694b88454ed8cf5256a77feeba4c6a227d7449283b93d8"
CODE_PINS = {
    "parent": "7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c",
    "child": "b1db7bdaff2a5ebbee1f2fde60571fc1030878cd58df1eb3d50c1025be177713",
    "selected": "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
}
# The unchanged shipping raw pins from the preceding production report (s7:8-12).
PROD_RAW = {
    "CODE.bin": CODE_PINS["selected"],
    "DATA.bin": "0d34c8c8107473ef747e31d0eae508bd509bdab2d5fde77657f52ab79ceb17cf",
    "manifest.json": "52d0b81ef8709eec0b7b8990a659ae3c6e0495661ed256e3e5ea199e2daf1f54",
}

# Section digests are from s3:8-32, with bounds where catalogued in s6:65-73.
# An absent bound must be recovered by exact digest match on the actual parent.
PRIOR = {
    "id-return": {
        ".return_hook": ("bb19ddbc71c1b1bf00aff19962cea720678459b3190281d82a42526827c3d69a",),
        ".return_select": ("4163d21ce65c54b21e69eb1845901c0c709c4809e05975cd56088c84b43f7422",),
        ".return_text": ("661edaeb9343b72a0adb3eaeb235cd1b298b79ceca22681e8bbcbac000e424ce",),
    },
    "pool-init": {
        ".hook_regular": ("9ee5f8c9b8a2deae611a3f9f08c9739cf6fd58d30ede45f97527828b3bf2d355",),
        ".hook_reset": ("cff6f566adc3930b15aa25eb8c4851862fe37460c12b6d0e7c739bda1c66ea68",),
        ".hook_small": ("a0e2daf9503bc5319f09e72a09a4be7b9cc6e7a092dae77e667d829729cca8eb",),
        ".hook_zero": ("7dc3134822239f261c70a7b17ba81c73699a183014a557191686b0ecd0e66f93",),
        ".pool_routes": ("91dd3685828f81687d846768c913fa45608691c82d2184cd17800948f3120c06",),
        ".pool_text": ("001831d8e6adb3c6344908edc69e8742e57d0b4365eb5c21fb7fed3f2939db73",),
    },
    "pool-setup": {
        ".setup_builder": ("5bb6c2b8af01dfcde80c8a78defdd7257f36e84035da6b9bd90512f84ff11ff2", 2214612598, 212),
        ".setup_leaf": ("933ed3ef76bb698deeccb68629c8dbf3abc94142a5d19973b11e07ea21fd0720", 2214612172, 66),
        ".setup_routes": ("bb138022f75ca7e7c1be16c599b768c8ee880d2db234a92b0f07d8e86b456f29", 2214965248, 952),
        ".setup_text": ("1d85d7659b4bc6f81e292fa814a558691f034bf58b0ec5a63ed62dc6303f96c0", 2214966200, 82),
    },
    "secondary-return": {
        ".put_hook": ("8e2b7790fbe84523cb26b01ffb8c145cf4b2ef7702eee08cd7ea766c059152fb", 2214612258, 4),
        ".put_select": ("c19e86a4a85da1bcf4642ac82794c0656acba74bd6294bff1031550cac17af69", 2214959104, 28),
        ".put_text": ("9608a0b8943fb102b9a31fbf630196463490883cb7c5ac3557b08b6caab192c3", 2214959132, 56),
    },
}

# Public entry, full size, native call instruction, native callee (s2:5-12).
WRAPPERS = {
    "band0": (0x8400FF88, 20, 0x8400FF90, 0x8400DCC0),
    "txcheck": (0x8400FB84, 48, 0x8400FBA6, 0x8400E30E),
    "pkt": (0x8400FEBE, 18, 0x8400FEC4, 0x8400DBBE),
    "txpkt": (0x8400FB2E, 18, 0x8400FB34, 0x8400E2BC),
    "ba": (0x8400FEAC, 18, 0x8400FEB2, 0x8400DC0E),
    "force": (0x8400FF0C, 20, 0x8400FF14, 0x8400DACE),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True, order=True)
class Span:
    pc: int
    size: int

    @property
    def end(self):
        return self.pc + self.size

    def contains(self, span):
        return self.pc <= span.pc < span.end <= self.end

    def overlaps(self, span):
        return self.pc < span.end and span.pc < self.end


ISLAND = Span(0x8405C000, 0x800)
RX_BODY, RX_HOOK = Span(ENTRY, BODY_BYTES), Span(HOOK, 4)


class Image:
    def __init__(self, role, raw):
        self.role, self.raw, self.digest = role, raw, sha(raw)
        self.extent = Span(BASE, len(raw))

    def at(self, span):
        require(self.extent.contains(span), f"{self.role}: out-of-CODE span at {span.pc:#x}")
        return self.raw[span.pc - BASE:span.end - BASE]


def disjoint(spans, extent, label):
    ordered = sorted(spans)
    require(all(extent.contains(s) for s in ordered), f"{label}: out of CODE")
    require(all(a.end <= b.pc for a, b in zip(ordered, ordered[1:])), f"{label}: overlapping spans")
    return ordered


def gaps(ordered, extent):
    end = extent.pc
    for span in ordered + [Span(extent.end, 0)]:
        if end < span.pc:
            yield Span(end, span.pc - end)
        end = span.end


def span_row(row):
    pc, size = row["pc"], row["bytes"]
    require(type(pc) is int and type(size) is int and not ((pc | size) & 1) and size > 0,
            "PAIR: invalid section/symbol bounds")
    return Span(pc, size)


def verify_bridge(body, body_pin, slice_pin):
    """Verify both pins, not just the two fences and compressed store slot."""
    require(len(body) == BODY_BYTES, "RX: expected a 16-byte body")
    require(sha(body[2:12]) == slice_pin, "RX: 10-byte slice digest mismatch")
    require(sha(body) == body_pin, "RX: 16-byte body digest mismatch")
    for offset in (2, 8):
        word = int.from_bytes(body[offset:offset + 4], "little")
        require((word & 0x707F) == 0x000F, "RX: expected FENCE in the pinned slot")
    require((body[6] & 3) != 3, "RX: owner-store slot is not a halfword instruction")


def jal(image, pc, target, rd=None):
    word = int.from_bytes(image.at(Span(pc, 4)), "little")
    require((word & 0x7F) == 0x6F and (rd is None or ((word >> 7) & 31) == rd),
            f"{image.role}: wrong JAL/link at {pc:#x}")
    imm = (((word >> 31) & 1) << 20) | (((word >> 12) & 255) << 12)
    imm |= (((word >> 20) & 1) << 11) | (((word >> 21) & 1023) << 1)
    if imm & (1 << 20):
        imm -= 1 << 21
    require(pc + imm == target, f"{image.role}: wrong JAL target at {pc:#x}")


def locate_prior(parent, shipping, missing):
    """Recover unlisted bounds with exact published SHA-256 pins.

    Search halfword windows around measured differences between the pinned
    images. Proximity only orders/bounds the search; it is not evidence of a
    match. A missing or ambiguous match in the locating pass fails the check.
    """
    remaining = {bytes.fromhex(pin): name for name, pin in missing.items()}
    found = {}
    delta = [i for i in range(0, len(parent.raw), 2) if parent.raw[i:i + 2] != shipping.raw[i:i + 2]]
    data = memoryview(parent.raw)
    for pad in (16, 64, 256, 1024):
        if not remaining:
            break
        windows = []
        for i in delta:
            lo, hi = max(0, i - pad), min(len(data), i + 2 + pad)
            if windows and lo <= windows[-1][1]:
                windows[-1] = (windows[-1][0], hi)
            else:
                windows.append((lo, hi))
        hits = {}
        for lo, hi in windows:
            for start in range(lo, hi, 2):
                for end in range(start + 2, hi + 1, 2):
                    pin = hashlib.sha256(data[start:end]).digest()
                    if pin in remaining:
                        name = remaining[pin]
                        require(name not in hits, f"{name}: ambiguous section bounds")
                        hits[name] = Span(BASE + start, end - start)
        found.update(hits)
        remaining = {pin: name for pin, name in remaining.items() if name not in hits}
    require(not remaining, "could not locate prior section(s): " + ", ".join(sorted(remaining.values())))
    return found


def prior_blocks(parent, child, shipping, edits):
    pins, bounds = {}, {}
    for generation, sections in PRIOR.items():
        for section, (pin, *coords) in sections.items():
            name = f"{generation}/{section}"
            pins[name] = pin
            if coords:
                bounds[name] = Span(*coords)
    bounds.update(locate_prior(parent, shipping, {n: pins[n] for n in pins.keys() - bounds.keys()}))
    protected = [RX_BODY, RX_HOOK, *bounds.values()]
    require(not any(p.overlaps(a) for p in protected for a in [ISLAND, *edits]),
            "W29 overlaps protected CODE")
    compared = different = 0
    for name, span in bounds.items():
        before, after = parent.at(span), child.at(span)
        require(sha(before) == pins[name] and after == before, f"{name}: prior section not preserved")
        if shipping.extent.contains(span):
            compared += 1
            different += shipping.at(span) != before
    require(different > 0, "no earlier embedded section differs from shipping")
    return len(bounds), compared, different


def byte_differences(a, b):
    return sum(x != y for x, y in zip(a, b))


def isolated_changes(parent, child, edits):
    require(parent.extent == child.extent, "parent/child CODE extent differs")
    ordered = disjoint(edits, parent.extent, "W29 edit set")
    for gap in gaps(ordered, parent.extent):
        require(parent.at(gap) == child.at(gap), f"non-edit CODE differs in gap at {gap.pc:#x}")
    return sum(byte_differences(parent.at(s), child.at(s)) for s in ordered)


def allowed_edits(parent, child, build, source):
    require(not any(parent.at(ISLAND)), "W29 island is not zero on direct W28")
    sections = {n: span_row(row) for n, row in build["sections"].items()}
    require(set(sections) == {f".cb_{n}" for n in WRAPPERS} | {".cb_routes", ".cb_text"},
            "PAIR: unexpected W29 sections")
    disjoint(sections.values(), child.extent, "W29 sections")
    for name, span in sections.items():
        require(sha(child.at(span)) == build["sections"][name]["sha256"], f"{name}: section digest mismatch")
    require(all(ISLAND.contains(sections[n]) for n in (".cb_routes", ".cb_text")),
            "W29 route/reader section leaves the reserved island")

    routes = {f"w29_{n}_route" for n in WRAPPERS}
    readers = {"w29_read_byte", "w29_read_word"}
    symbols = {n: span_row(row) for n, row in build["symbols"].items()}
    require(set(symbols) == routes | readers | {f"w29_{n}" for n in WRAPPERS}, "PAIR: unexpected W29 symbols")
    edits = []
    for name in sorted(routes | readers):
        span = symbols[name]
        section = ".cb_routes" if name in routes else ".cb_text"
        require(sections[section].contains(span) and any(child.at(span)), f"{name}: wrong bounds or empty")
        edits.append(span)

    require(set(source["wrappers"]) == set(WRAPPERS), "SOURCE: unexpected wrapper inventory")
    for name, (pc, size, call, inner) in WRAPPERS.items():
        section, span = f".cb_{name}", Span(pc, size)
        require(span == sections[section] == symbols[f"w29_{name}"], f"{name}: public extent mismatch")
        before, after = parent.at(span), child.at(span)
        original = sha(before)
        require(build["original"][section] == original, f"{name}: original digest mismatch")
        route = symbols[f"w29_{name}_route"].pc
        jal(parent, call, inner, rd=1)
        if name == "txcheck":
            slot = Span(call - 2, 6)
            require(child.at(Span(slot.pc, 2)) == b"\x22\x85", "txcheck: missing c.mv a0,s0")
            jal(child, call, route, rd=1)
        else:
            slot = Span(pc, 4)
            jal(child, pc, route, rd=0)
        require(source["wrappers"][name] == {
            "pc": pc, "bytes": size, "replacement_bytes": slot.size,
            "different_bytes": byte_differences(before, after), "original": original, "candidate": sha(after),
        }, f"{name}: actual bytes disagree with SOURCE")
        edits.append(slot)
    return edits


def unique_object(items):
    obj = {}
    for key, value in items:
        require(key not in obj, f"duplicate JSON key: {key}")
        obj[key] = value
    return obj


def read_local(path):
    require(path.is_file(), f"missing local file: {path.name}")
    return path.read_bytes()


def configured(key):
    path = os.environ.get(key)
    require(path, f"required local input is not configured: {key}")
    return Path(path)


def check():
    """Check static CODE and report binding. Does not observe RX execution or DATA."""
    here = configured("W29_HERE")
    order_raw, pair_raw, source_raw, prod_raw = [read_local(here / f"{n}.json")
                                                for n in ("ORDERING", "PAIR", "SOURCE", "PRODUCTION")]
    order, pair, source, prod = [json.loads(raw, object_pairs_hook=unique_object)
                                  for raw in (order_raw, pair_raw, source_raw, prod_raw)]
    images = {side: Image(side, read_local(configured(env))) for side, env in (
        ("parent", "W29_PARENT_CODE"), ("child", "W29_CHILD_CODE"), ("selected", "W29_SHIPPING_CODE"),
    )}
    parent, child, shipping = (images[side] for side in ("parent", "child", "selected"))
    require({side: image.digest for side, image in images.items()} == CODE_PINS, "actual CODE role/pin mismatch")
    require(sha(pair_raw) == PAIR_SHA == order["pair"] == source["pair"], "PAIR report binding mismatch")
    require(all(prod["raw"].get(name) == pin for name, pin in PROD_RAW.items())
            and shipping.digest == prod["raw"]["CODE.bin"]
            and prod["components"] == 23 and prod["linked_tests"] == 25,
            "PRODUCTION shipping pins/counts mismatch")
    require(all(row["physical"] is False for row in (order, pair, source, prod))
            and all(row["production_selected"] is False for row in (pair, pair["loader"], prod)),
            "unexpected physical/production selection metadata")

    coords = {"entry": ENTRY, "hook": HOOK, "body_bytes": BODY_BYTES, "slice_bytes": SLICE_BYTES,
              "first_fence": ENTRY + 2, "owner_store": ENTRY + 6, "second_fence": ENTRY + 8}
    require(set(order) == set(coords) | {"pair", "physical", "previous", "cohorts"}
            and all(type(order[k]) is int and order[k] == v for k, v in coords.items()),
            "ORDERING layout/schema mismatch")
    require(order["previous"] == "5012076c9ab8aae5ac7073f986957d1d42f7ed31b3939a0dfecd30f8b4b5818b",
            "ORDERING previous-report pin mismatch")
    require(set(order["cohorts"]) == set(images), "ORDERING cohort inventory mismatch")
    expected_prior = {f"2026-12-05-npu-{gen}": {name: row[0] for name, row in secs.items()}
                      for gen, secs in PRIOR.items()}
    build, rows = pair["build"], pair["loader"]["rows"]
    require(build["parent_code"] == parent.digest and build["code"] == child.digest, "PAIR build ancestry mismatch")
    # The loader's 'parent' is the selected shipping comparator, not direct W28.
    for side, row, raw_data in (("child", rows["candidate"], build["data"]),
                                ("selected", rows["parent"], prod["raw"]["DATA.bin"])):
        require(row["code"] == row["copied"] == images[side].digest and row["data"] == raw_data,
                f"{side}: loader report CODE/raw DATA pin mismatch")
    runtime_pins = {  # Report cross-check only; no initialized DATA images are read.
        "parent": "1a678283f1692cae8d11ea734b8093a232cdc65219879be3b69b31e5c34e0e47",
        "child": rows["candidate"]["runtime_data"], "selected": rows["parent"]["runtime_data"],
    }
    body, hook = parent.at(RX_BODY), parent.at(RX_HOOK)
    for side, image in images.items():
        row = order["cohorts"][side]
        require(row == {
            "code": image.digest, "ordered_body": BODY_SHA, "ordered_slice": SLICE_SHA,
            "prior_sections": {} if side == "selected" else expected_prior, "runtime_data": runtime_pins[side],
        }, f"{side}: ORDERING cohort pins/schema mismatch")
        verify_bridge(image.at(RX_BODY), row["ordered_body"], row["ordered_slice"])
        jal(image, HOOK, ENTRY)
        require(image.at(RX_BODY) == body and image.at(RX_HOOK) == hook, f"{side}: RX bridge/hook differs from W28")

    edits = allowed_edits(parent, child, build, source)
    changed = isolated_changes(parent, child, edits)
    require(changed == build["different_code_bytes"], "actual changed CODE byte count disagrees with PAIR")
    n_prior, compared, different = prior_blocks(parent, child, shipping, edits)
    return {
        "rx": {"entry": hex(ENTRY), "hook": hex(HOOK), "body_bytes": len(body),
               "slice_bytes": len(body[2:12]), "images": len(images)},
        "prior_sections": n_prior,
        "prior_vs_shipping": {"compared": compared, "different": different},
        "shipping_code": shipping.digest,
        "production_report": {"components": prod["components"], "linked_tests": prod["linked_tests"]},
        "changed_code_bytes": changed,
        "edit_scope_bytes": sum(span.size for span in edits),
    }


if __name__ == "__main__":
    print(json.dumps(check(), separators=(",", ":"), sort_keys=True))
