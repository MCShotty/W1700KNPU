#!/usr/bin/env python3
"""Offline W29 preservation checks. Never runs or modifies a CODE image."""

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import sys


BASE = 0x84000000
# s1:3, s2:3-16, s3:2-11, s4:2-11. Build ancestry is not loader cohort naming.
PARENT_CODE = "7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c"
SELECTED_CODE = "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b"
EARLIER_CODE = {
    SELECTED_CODE,
    "6114c8d663a9a7269f5bbbb4b0b4ab2b8bba568954669105448c647bf3041f71",
    "633ffee99d979972924b0df35c8d41af48395c3f19cc79b1301bbed55740d91a",
}
FENCE_SHA = "5f200593e372f082263e328a1d887dcff8f03e2d115e1ba5671613473c08c685"
FIRST_FENCE, OWNER_STORE, SECOND_FENCE = 2214936622, 2214936626, 2214936628  # s2:19-25
FENCE_BYTES, TRIPLET_BYTES = 16, 10
TX_DIAG = 0x8400FBA0  # s1:7. Its link value is fba4; the instruction there changes.


class Refusal(ValueError):
    """A required pin, bound, or preservation check did not hold."""


def require(test, message):
    if not test:
        raise Refusal(message)


@dataclass(frozen=True, order=True)
class Span:
    pc: int
    size: int

    @property
    def end(self):
        return self.pc + self.size

    def covers(self, other):
        return self.pc <= other.pc and other.end <= self.end

    def overlaps(self, other):
        return self.pc < other.end and other.pc < self.end

    def report(self):
        return {"pc": hex(self.pc), "bytes": self.size}


@dataclass(frozen=True)
class Pin:
    span: Span
    sha: str


ISLAND = Span(0x8405C000, 0x800)  # s1:12, half-open
# Exact section contents pinned at the CODE PCs (s4:33-51, s3:72-93).
KNOWN = {
    "W27/.put_hook": Pin(Span(2214612258, 4), "8e2b7790fbe84523cb26b01ffb8c145cf4b2ef7702eee08cd7ea766c059152fb"),
    "W27/.put_select": Pin(Span(2214959104, 28), "c19e86a4a85da1bcf4642ac82794c0656acba74bd6294bff1031550cac17af69"),
    "W27/.put_text": Pin(Span(2214959132, 56), "9608a0b8943fb102b9a31fbf630196463490883cb7c5ac3557b08b6caab192c3"),
    "W28/.setup_builder": Pin(Span(2214612598, 212), "5bb6c2b8af01dfcde80c8a78defdd7257f36e84035da6b9bd90512f84ff11ff2"),
    "W28/.setup_leaf": Pin(Span(2214612172, 66), "933ed3ef76bb698deeccb68629c8dbf3abc94142a5d19973b11e07ea21fd0720"),
    "W28/.setup_routes": Pin(Span(2214965248, 952), "bb138022f75ca7e7c1be16c599b768c8ee880d2db234a92b0f07d8e86b456f29"),
    "W28/.setup_text": Pin(Span(2214966200, 82), "1d85d7659b4bc6f81e292fa814a558691f034bf58b0ec5a63ed62dc6303f96c0"),
}
OLD_ISLAND_BODIES = ("W27/.put_select", "W27/.put_text", "W28/.setup_routes", "W28/.setup_text")


@dataclass(frozen=True)
class Wrapper:
    request: str
    name: str
    public: Span
    call: int
    inner: int

    @property
    def route(self):
        return f"w29_{self.name}_route"

    @property
    def hook(self):
        return Span(self.call - 2, 6) if self.name == "txcheck" else Span(self.public.pc, 4)


# s1:5-12. In particular, 142 = total public function extents, not writable bytes.
WRAPPERS = (
    Wrapper("18", "band0", Span(0x8400FF88, 20), 0x8400FF90, 0x8400DCC0),
    Wrapper("32", "txcheck", Span(0x8400FB84, 48), 0x8400FBA6, 0x8400E30E),
    Wrapper("8", "pkt", Span(0x8400FEBE, 18), 0x8400FEC4, 0x8400DBBE),
    Wrapper("23", "txpkt", Span(0x8400FB2E, 18), 0x8400FB34, 0x8400E2BC),
    Wrapper("7", "ba", Span(0x8400FEAC, 18), 0x8400FEB2, 0x8400DC0E),
    Wrapper("12", "force", Span(0x8400FF0C, 20), 0x8400FF14, 0x8400DACE),
)
SYMBOLS = {w.route for w in WRAPPERS} | {"w29_read_byte", "w29_read_word"}


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(value, label):
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value), f"{label}: need a SHA-256 pin")
    return value


class Code:
    def __init__(self, role, raw, expected):
        self.role, self.raw, self.sha = role, raw, sha256(raw)
        self.extent = Span(BASE, len(raw))
        require(self.sha == expected, f"{role}: CODE SHA-256 mismatch")

    def at(self, span):
        require(span.size > 0 and self.extent.covers(span), f"{self.role}: out-of-CODE span {span}")
        return self.raw[span.pc - BASE:span.end - BASE]


def pin_code(code, pin, name):
    require(sha256(code.at(pin.span)) == pin.sha, f"{code.role}: {name} section/bound SHA-256 mismatch")


def unchanged(parent, child, span, name):
    a, b = parent.at(span), child.at(span)
    if a != b:
        i = next(i for i, (x, y) in enumerate(zip(a, b)) if x != y)
        raise Refusal(f"{name}: differs from direct W28 parent at {span.pc + i:#010x}")


def fence_body(code):
    # The catalogue gives the three PCs, not the start of the enclosing 16 bytes.
    # Search only the aligned windows that contain all ten bytes at those PCs.
    candidates = [Span(pc, FENCE_BYTES) for pc in range(
        SECOND_FENCE + 4 - FENCE_BYTES, FIRST_FENCE + 1, 2
    )]
    hits = [s for s in candidates if code.extent.covers(s) and sha256(code.at(s)) == FENCE_SHA]
    require(len(hits) == 1, "RX-ordering: no unique pinned 16-byte body at the selected PCs")
    for pc in (FIRST_FENCE, SECOND_FENCE):
        opcode = int.from_bytes(code.at(Span(pc, 4)), "little")
        require(opcode & 0x707F == 0x000F, f"RX-ordering: not a FENCE at {pc:#010x}")
    store = int.from_bytes(code.at(Span(OWNER_STORE, 2)), "little")
    require(store & 3 != 3, "RX-ordering: owner-store slot is not a 16-bit instruction")
    # Exact store bits are bound by the selected body SHA, not a guessed C-store subtype.
    return hits[0]


def direct_parent(raw):
    parent = Code("direct W28 parent", raw, PARENT_CODE)
    body = fence_body(parent)
    for name, pin in KNOWN.items():
        pin_code(parent, pin, name)
    require(not any(parent.at(ISLAND)), "W29 island: direct W28 parent is not all zero")
    return parent, body


def fence_report(body):
    return dict(body.report(), sha256=FENCE_SHA, selected_code_pin=SELECTED_CODE,
                triplet_bytes=TRIPLET_BYTES, first_fence=hex(FIRST_FENCE),
                owner_store=hex(OWNER_STORE), second_fence=hex(SECOND_FENCE))


def verify_catalogue(parent_raw):
    parent, body = direct_parent(parent_raw)
    return {"status": "parent-catalogue-only",
            "direct_w28_code": parent.sha, "rx_ordering": fence_report(body),
            "sections": {name: pin.span.report() for name, pin in KNOWN.items()},
            "parent_island_zero": ISLAND.report(),
            "not_checked": ["W29 preservation", "W25/W26 and native bounds",
                            "old reservation layout", "shipping comparator"]}


def mapping(row, label, keys=None):
    require(type(row) is dict, f"{label}: expected an object")
    require(all(type(k) is str and k.strip() for k in row), f"{label}: invalid name")
    if keys is not None:
        require(set(row) == set(keys), f"{label}: missing or unexpected keys")
    else:
        require(bool(row), f"{label}: no bounds supplied")
    return row


def span_row(row, label, *, pinned=False):
    mapping(row, label, ("pc", "bytes", "sha256") if pinned else ("pc", "bytes"))
    pc, size = row["pc"], row["bytes"]
    require(type(pc) is int and type(size) is int and BASE <= pc < pc + size <= (1 << 32),
            f"{label}: invalid CODE PC/byte count")
    return Span(pc, size)


def pin_row(row, label):
    return Pin(span_row(row, label, pinned=True), digest(row["sha256"], label))


def aligned(span, label):
    require(not ((span.pc | span.size) & 1), f"{label}: not a whole halfword-aligned span")


def disjoint(rows, label):
    spans = sorted(rows)
    require(all(a.end <= b.pc for a, b in zip(spans, spans[1:])), f"{label}: overlapping spans")
    return spans


def covered(span, spans):
    end = span.pc
    for s in sorted(spans):
        if s.pc > end:
            break
        end = max(end, s.end)
        if end >= span.end:
            return True
    return False


def jal_to(code, pc, rd, target, label):
    word = int.from_bytes(code.at(Span(pc, 4)), "little")
    require(word & 0x7F == 0x6F and ((word >> 7) & 31) == rd, f"{label}: wrong JAL/link at {pc:#010x}")
    off = (((word >> 31) & 1) << 20) | (((word >> 12) & 255) << 12)
    off |= (((word >> 20) & 1) << 11) | (((word >> 21) & 1023) << 1)
    if off & (1 << 20):
        off -= 1 << 21
    require(pc + off == target, f"{label}: wrong JAL destination at {pc:#010x}")


def native_and_legacy(book):
    protected = dict(KNOWN)
    inherited = mapping(book["inherited"], "inherited", ("W25", "W26"))
    for gen, rows in inherited.items():
        for name, row in mapping(rows, gen).items():
            label = f"{gen}/{name}"
            protected[label] = pin_row(row, label)
    native = mapping(book["native"], "native", ("registration", "ack", "logging", "handlers"))
    for kind in ("registration", "ack", "logging"):
        for name, row in mapping(native[kind], kind).items():
            label = f"native/{kind}/{name}"
            protected[label] = pin_row(row, label)
    handlers = mapping(native["handlers"], "handlers", [w.request for w in WRAPPERS])
    for w in WRAPPERS:
        label = f"native/handler/{w.request}"
        pin = pin_row(handlers[w.request], label)
        require(pin.span.pc == w.inner, f"{label}: not anchored to its original native entry")
        aligned(pin.span, label)
        protected[label] = pin
    return protected


def check_reservations(parent, child, rows, allowed):
    mapping(rows, "reservations")
    require("packets" in rows, "reservations: need the catalogued packets disposition")
    old = {}
    outside = False
    for name, row in rows.items():
        label = f"reservation/{name}"
        if name == "packets" and type(row) is dict and set(row) == {"outside_code"}:
            ref = row["outside_code"]
            require(type(ref) is str and bool(ref.strip()), f"{label}: need the non-CODE layout reference")
            outside = True
            continue
        s = span_row(row, label)
        require(not s.overlaps(ISLAND), f"{label}: overlaps the proposed W29 island")
        require(not any(s.overlaps(a) for a in allowed), f"{label}: overlaps a W29 edit")
        unchanged(parent, child, s, label)
        old[label] = s
    for name in OLD_ISLAND_BODIES:
        require(covered(KNOWN[name].span, old.values()), f"reservations: missing coverage for {name}")
    return old, outside


def verify(parent_raw, child_raw, shipping_raw, book):
    """Verify using an independently authenticated pin book (CLI authenticates its bytes)."""
    mapping(book, "pin book", ("schema", "parent_code", "child_code", "shipping_code",
                              "sections", "symbols", "inherited", "native", "reservations"))
    require(type(book["schema"]) is int and book["schema"] == 1, "pin book: unsupported schema")
    require(book["parent_code"] == PARENT_CODE, "pin book: not bound to direct W28 parent")
    child_pin = digest(book["child_code"], "child_code")
    stock_pin = digest(book["shipping_code"], "shipping_code")
    require(len({PARENT_CODE, child_pin, stock_pin}) == 3 and
            not ({child_pin, stock_pin} & EARLIER_CODE),
            "CODE roles: direct parent, candidate, and shipping must be distinct from each other and earlier cohorts")
    parent, body = direct_parent(parent_raw)
    child = Code("W29 candidate", child_raw, child_pin)
    stock = Code("shipping comparator", shipping_raw, stock_pin)
    require(child.extent == parent.extent, "W29 candidate: CODE extent changed")

    symbols = {name: span_row(row, name) for name, row in mapping(book["symbols"], "symbols", SYMBOLS).items()}
    for name, s in symbols.items():
        aligned(s, name)
        require(ISLAND.covers(s), f"{name}: outside W29 island")
        require(any(child.at(s)), f"{name}: empty W29 symbol body")
    allowed = disjoint([w.hook for w in WRAPPERS] + list(symbols.values()), "W29 edits")
    sections = {name: pin_row(row, name) for name, row in mapping(book["sections"], "sections").items()}
    section_spans = disjoint((p.span for p in sections.values()), "W29 sections")
    for name, pin in sections.items():
        require(ISLAND.covers(pin.span) or any(w.public.covers(pin.span) for w in WRAPPERS),
                f"{name}: W29 section straddles a public/island bound")
        pin_code(child, pin, name)
    for s in allowed:
        require(covered(s, section_spans), f"W29 edit at {s.pc:#010x}: missing section pin coverage")

    protected = native_and_legacy(book)
    for name, pin in protected.items():
        require(not any(pin.span.overlaps(s) for s in allowed), f"{name}: overlaps a W29 edit")
        pin_code(parent, pin, name)
        pin_code(child, pin, name)
        unchanged(parent, child, pin.span, name)
    unchanged(parent, child, body, "RX-ordering 16-byte body")
    bounds = {name: pin.span for name, pin in protected.items()}
    bounds["RX-ordering/body"] = body
    bounds["native/logging/txcheck-diagnostic-call"] = Span(TX_DIAG, 4)
    unchanged(parent, child, bounds["native/logging/txcheck-diagnostic-call"], "native diagnostic call")
    old, packets_outside = check_reservations(parent, child, book["reservations"], allowed)

    calls = []
    for w in WRAPPERS:
        label = w.name
        parent.at(w.public)
        jal_to(parent, w.call, 1, w.inner, f"{label} W28 native call")
        route = symbols[w.route].pc
        if label == "txcheck":
            # c.mv a0,s0 (not the original compressed load at this now-repurposed link PC).
            require(child.at(Span(w.call - 2, 2)) == b"\x22\x85", "txcheck: missing c.mv a0,s0")
            jal_to(child, w.call, 1, route, "txcheck W29 route call")
        else:
            jal_to(child, w.public.pc, 0, route, f"{label} W29 entry redirect")
            unchanged(parent, child, Span(w.call, 4), f"{label} native call")
        calls.append({"id": int(w.request), "call_pc": hex(w.call), "original_target": hex(w.inner),
                      "call_link": hex(w.call + 4), "w29_call_target": hex(route if label == "txcheck" else w.inner)})

    # No write permission from a whole wrapper, section, or reservation. In
    # particular check gaps *inside* a hashed section between symbol extents.
    end = BASE
    for s in allowed + [Span(parent.extent.end, 0)]:
        if end < s.pc:
            unchanged(parent, child, Span(end, s.pc - end), "non-edit CODE (gap or other inherited bytes)")
        end = s.end

    # Stock is informative at these PCs, never the preservation oracle.
    stock_comparison = {}
    for name, s in bounds.items():
        if not stock.extent.covers(s):
            stock_comparison[name] = "out-of-range"
        else:
            stock_comparison[name] = "same" if stock.at(s) == parent.at(s) else "different"
    return {"status": "preserved-at-pinned-CODE-bounds",
            "code": {"direct_w28_parent": parent.sha, "w29_candidate": child.sha, "shipping_comparator": stock.sha},
            "rx_ordering": fence_report(body), "bound_checks": {n: s.report() for n, s in bounds.items()},
            "old_code_reservations": {n: s.report() for n, s in old.items()},
            "packets": "outside CODE per pinned layout; not checked" if packets_outside else "CODE reservation unchanged",
            "parent_island_zero": ISLAND.report(),
            "allowed_spans": [s.report() for s in allowed],
            "unchanged_complement_bytes": parent.extent.size - sum(s.size for s in allowed),
            "calls": calls, "txcheck_diagnostic_link": hex(TX_DIAG + 4),
            "stock_at_parent_pcs": stock_comparison}


def unique_object(pairs):
    row = {}
    for name, value in pairs:
        require(name not in row, f"pin book: duplicate key {name}")
        row[name] = value
    return row


def load_book(raw, expected):
    require(sha256(raw) == digest(expected, "pin book"), "pin book: SHA-256 mismatch")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)


def read_local(path, label):
    require(bool(path), f"{label}: no local input path configured")
    p = Path(path)
    require(p.is_file(), f"{label}: need a local regular file")
    return p.read_bytes()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent-code", default=os.environ.get("W29_PARENT_CODE"))
    parser.add_argument("--child-code", default=os.environ.get("W29_CHILD_CODE"))
    parser.add_argument("--shipping-code", default=os.environ.get("W29_SHIPPING_CODE"))
    parser.add_argument("--pins", help="independently reviewed local JSON pin book")
    parser.add_argument("--pins-sha256", help="expected digest from the review, not from the inputs under test")
    parser.add_argument("--catalogue-only", action="store_true", help="check the built-in pins on W28 only")
    args = parser.parse_args(argv)
    try:
        if args.catalogue_only:
            require(args.pins is None and args.pins_sha256 is None, "catalogue-only does not use supplemental pins")
            result = verify_catalogue(read_local(args.parent_code, "direct W28 parent"))
        else:
            book = load_book(read_local(args.pins, "pin book"), args.pins_sha256)
            result = verify(read_local(args.parent_code, "direct W28 parent"),
                            read_local(args.child_code, "W29 candidate"),
                            read_local(args.shipping_code, "shipping comparator"), book)
    except (OSError, ValueError) as exc:
        print(f"not verified: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
