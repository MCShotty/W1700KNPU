"""Static checker tests using fabricated byte arrays and fixture-only pins."""

from copy import deepcopy
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

import inherited as v


def h(raw):
    return sha256(raw).hexdigest()


def put(raw, pc, data):
    i = pc - v.BASE
    assert 0 <= i <= len(raw) - len(data)
    raw[i:i + len(data)] = data


def read(raw, span):
    return bytes(raw[span.pc - v.BASE:span.end - v.BASE])


def bound(span, raw=None):
    row = {"pc": span.pc, "bytes": span.size}
    if raw is not None:
        row["sha256"] = h(read(raw, span))
    return row


def fixture_jal(pc, dest, rd):
    off = dest - pc
    assert -(1 << 20) <= off < (1 << 20) and off % 2 == 0
    bits = off & 0x1FFFFF
    word = 0x6F | rd << 7
    word |= ((bits >> 12) & 0xFF) << 12 | ((bits >> 11) & 1) << 20
    word |= ((bits >> 1) & 0x3FF) << 21 | (bits >> 20) << 31
    return word.to_bytes(4, "little")


class PreservationTests(unittest.TestCase):
    def setUp(self):
        parent = bytearray(v.ISLAND.end - v.BASE + 0x20)
        self.triplet = bytes.fromhex("0f003003 04c0 0f003003")
        self.body = v.Span(v.FIRST_FENCE - 4, 16)
        put(parent, self.body.pc, b"\x13\0\0\0" + self.triplet + b"\x01\0")
        known = {}
        for i, (name, pin) in enumerate(v.KNOWN.items()):
            put(parent, pin.span.pc, bytes([0x40 + i]) * pin.span.size)
            known[name] = v.Pin(pin.span, h(read(parent, pin.span)))

        self.legacy = {"W25": v.Span(v.BASE + 0x1000, 8), "W26": v.Span(v.BASE + 0x1020, 8)}
        self.native = {"registration": v.Span(v.BASE + 0x1040, 8), "ack": v.Span(v.BASE + 0x1060, 8),
                       "logging": v.Span(v.BASE + 0x1080, 8)}
        for s in (*self.legacy.values(), *self.native.values()):
            put(parent, s.pc, b"\x01\0" * 4)
        put(parent, v.TX_DIAG, fixture_jal(v.TX_DIAG, self.native["logging"].pc, 1))
        put(parent, v.TX_DIAG + 4, b"\x08\x44")  # fixture's original halfword
        for w in v.WRAPPERS:
            put(parent, w.call, fixture_jal(w.call, w.inner, 1))
            put(parent, w.inner, b"\x01\0" * 4)

        self.old = {
            "packets": v.Span(v.BASE + 0x50000, 32),
            "w27-slot": v.Span(known["W27/.put_select"].span.pc, 0x100),
            "w28-slot": v.Span(known["W28/.setup_routes"].span.pc, 0x800),
        }
        put(parent, self.old["packets"].pc, b"\x01\0")
        child = bytearray(parent)
        symbols = {}
        for i, name in enumerate(sorted(v.SYMBOLS)):
            # Gaps within one pinned section are deliberately not in any symbol.
            s = v.Span(v.ISLAND.pc + i * 16, 8)
            put(child, s.pc, b"\x13\0\0\0\x67\x80\0\0")
            symbols[name] = s
        self.tx = next(w for w in v.WRAPPERS if w.name == "txcheck")
        for w in v.WRAPPERS:
            route = symbols[w.route].pc
            if w == self.tx:
                put(child, w.hook.pc, b"\x22\x85" + fixture_jal(w.call, route, 1))
            else:
                put(child, w.hook.pc, fixture_jal(w.hook.pc, route, 0))
        stock = bytearray(parent)
        for pc in (self.native["registration"].pc, self.body.pc):
            stock[pc - v.BASE] ^= 1

        self.parent, self.child, self.stock = map(bytes, (parent, child, stock))
        self.sections = {f".{w.name}": w.public for w in v.WRAPPERS}
        self.sections[".new-island"] = v.Span(v.ISLAND.pc, len(symbols) * 16)
        self.book = {
            "schema": 1, "parent_code": h(parent), "child_code": h(child), "shipping_code": h(stock),
            "sections": {n: bound(s, child) for n, s in self.sections.items()},
            "symbols": {n: bound(s) for n, s in symbols.items()},
            "inherited": {n: {"fixture": bound(s, parent)} for n, s in self.legacy.items()},
            "native": dict({n: {"fixture": bound(s, parent)} for n, s in self.native.items()},
                           handlers={w.request: bound(v.Span(w.inner, 8), parent) for w in v.WRAPPERS}),
            "reservations": {n: bound(s) for n, s in self.old.items()},
        }
        pins = patch.multiple(v, PARENT_CODE=h(parent), FENCE_SHA=h(read(parent, self.body)), KNOWN=known)
        pins.start()
        self.addCleanup(pins.stop)

    def verify(self, child=None, book=None, stock=None):
        return v.verify(self.parent, self.child if child is None else child, self.stock if stock is None else stock,
                        self.book if book is None else book)

    def refreshed(self, child, sections=False):
        # Re-pin only fabricated W29 inputs to exercise checks beyond the whole CODE digest.
        result = deepcopy(self.book)
        result["child_code"] = h(child)
        if sections:
            result["sections"] = {n: bound(s, child) for n, s in self.sections.items()}
        return result

    def refuse_byte(self, pc, why, *, sections=False):
        changed = bytearray(self.child)
        changed[pc - v.BASE] ^= 1
        with self.assertRaisesRegex(v.Refusal, why):
            self.verify(changed, self.refreshed(changed, sections))

    def test_full_check_and_distinct_stock(self):
        result = self.verify()
        self.assertEqual(result["status"], "preserved-at-pinned-CODE-bounds")
        self.assertEqual(result["code"], {"direct_w28_parent": h(self.parent), "w29_candidate": h(self.child),
                                          "shipping_comparator": h(self.stock)})
        self.assertEqual(result["rx_ordering"]["pc"], hex(self.body.pc))
        self.assertEqual(result["rx_ordering"]["bytes"], 16)
        self.assertEqual(result["rx_ordering"]["triplet_bytes"], 10)
        self.assertEqual(result["stock_at_parent_pcs"]["RX-ordering/body"], "different")
        self.assertEqual(result["stock_at_parent_pcs"]["native/registration/fixture"], "different")
        self.assertEqual(result["stock_at_parent_pcs"]["native/ack/fixture"], "same")
        self.assertEqual([c["id"] for c in result["calls"]], [18, 32, 8, 23, 7, 12])
        for call in result["calls"]:
            if call["id"] == 32:
                self.assertEqual(call["call_link"], "0x8400fbaa")
                self.assertEqual(call["w29_call_target"], hex(self.book["symbols"][self.tx.route]["pc"]))
                self.assertNotEqual(call["original_target"], call["w29_call_target"])
            else:
                self.assertEqual(call["original_target"], call["w29_call_target"])
        self.assertEqual(result["txcheck_diagnostic_link"], "0x8400fba4")
        self.assertEqual(result["unchanged_complement_bytes"], len(self.parent) - (5 * 4 + 6 + 8 * 8))

    def test_catalogue_mode_explicitly_partial(self):
        result = v.verify_catalogue(self.parent)
        self.assertIn("W29 preservation", result["not_checked"])
        self.assertEqual(set(result["sections"]), set(v.KNOWN))

    def test_whole_16_bytes_not_only_middle_ten(self):
        for pc in (self.body.pc, self.body.end - 1):
            with self.subTest(pc=hex(pc)):
                self.refuse_byte(pc, "RX-ordering 16-byte body")
        with patch.object(v, "FENCE_SHA", h(self.triplet)):
            with self.assertRaisesRegex(v.Refusal, "no unique pinned 16-byte body"):
                v.verify_catalogue(self.parent)

    def test_independent_legacy_and_native_checks(self):
        cases = [(n + "/fixture", s.end - 1) for n, s in self.legacy.items()]
        cases += [(n, pin.span.end - 1) for n, pin in v.KNOWN.items()]
        cases += [("native/" + n + "/fixture", s.end - 1) for n, s in self.native.items()]
        cases += [("native/handler/" + w.request, w.inner + 7) for w in v.WRAPPERS]
        cases += [("native diagnostic call", v.TX_DIAG + 3)]
        for why, pc in cases:
            with self.subTest(bound=why):
                self.refuse_byte(pc, why, sections=True)

    def test_rejects_gap_and_old_reservation_changes_even_when_redigested(self):
        gaps = (v.WRAPPERS[3].public.end + 5, v.ISLAND.pc + 8, v.ISLAND.end - 1, v.ISLAND.end + 7)
        for pc in gaps:
            with self.subTest(pc=hex(pc)):
                self.refuse_byte(pc, "non-edit CODE", sections=True)
        self.refuse_byte(self.old["packets"].end - 1, "reservation/packets")
        self.refuse_byte(self.old["w27-slot"].end - 1, "reservation/w27-slot")

    def test_pinned_section_inside_allowed_symbol(self):
        self.refuse_byte(v.ISLAND.pc, r"\.new-island section/bound SHA-256 mismatch")

    def test_rejects_even_blank_old_reservation_in_new_window(self):
        self.book["reservations"]["blank-old"] = bound(v.Span(v.ISLAND.end - 8, 8))
        with self.assertRaisesRegex(v.Refusal, "reservation/blank-old: overlaps"):
            self.verify()

    def test_nonzero_direct_parent_window(self):
        parent = bytearray(self.parent)
        put(parent, v.ISLAND.end - 2, b"\x01\0")
        with patch.object(v, "PARENT_CODE", h(parent)):
            with self.assertRaisesRegex(v.Refusal, "parent is not all zero"):
                v.verify_catalogue(parent)

    def test_wrong_txcheck_call_target_or_link(self):
        old_call = read(self.parent, v.Span(self.tx.call, 4))
        route_pc = self.book["symbols"][self.tx.route]["pc"]
        for new_call, why in ((old_call, "wrong JAL destination"),
                              (fixture_jal(self.tx.call, route_pc, 0), "wrong JAL/link")):
            with self.subTest(failure=why):
                child = bytearray(self.child)
                put(child, self.tx.call, new_call)
                with self.assertRaisesRegex(v.Refusal, "txcheck W29 route call: " + why):
                    self.verify(child, self.refreshed(child, sections=True))

    def test_refuses_unbound_or_mislabeled_inputs(self):
        with self.assertRaisesRegex(v.Refusal, "shipping comparator: CODE SHA-256 mismatch"):
            self.verify(stock=self.parent)
        bad = deepcopy(self.book)
        bad["shipping_code"] = h(self.parent)
        with self.assertRaisesRegex(v.Refusal, "CODE roles"):
            self.verify(book=bad)
        bad = deepcopy(self.book)
        bad["native"]["handlers"]["32"]["pc"] += 2
        with self.assertRaisesRegex(v.Refusal, "not anchored to its original native entry"):
            self.verify(book=bad)
        bad = deepcopy(self.book)
        del bad["inherited"]["W25"]
        with self.assertRaisesRegex(v.Refusal, "inherited: missing"):
            self.verify(book=bad)
        bad = deepcopy(self.book)
        del bad["reservations"]["w28-slot"]
        with self.assertRaisesRegex(v.Refusal, "reservations: missing coverage"):
            self.verify(book=bad)

    def test_reviewed_pin_book_integrity_and_duplicate_keys(self):
        raw = json.dumps(self.book).encode()
        self.assertEqual(v.load_book(raw, h(raw)), self.book)
        with self.assertRaisesRegex(v.Refusal, "pin book: SHA-256 mismatch"):
            v.load_book(raw + b" ", h(raw))
        duplicated = b'{"schema": 1, "schema": 1}'
        with self.assertRaisesRegex(v.Refusal, "duplicate key"):
            v.load_book(duplicated, h(duplicated))


if __name__ == "__main__":
    unittest.main()
