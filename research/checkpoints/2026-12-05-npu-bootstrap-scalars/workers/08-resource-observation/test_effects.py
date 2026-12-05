"""Offline unittest checks; all event and body data are inert local fixtures.

Digest literals reproduce the relevant s2/s3 metadata only. Other publication
pins, byte slices, and event positions are synthetic, not inferred firmware
behavior. Negative controls edit fixture copies, not messages or firmware.
"""

from dataclasses import replace
from hashlib import sha256
import json
import unittest

from effects import (
    CodeSlices,
    EvidenceError,
    FieldPublication,
    ImplementationEntry,
    ImplementationReturn,
    NominalReference,
    Position,
    check,
    delivery_anchors,
)

_INCOMING = {
    "txcheck": "225eb5b49d2541a70fa53812547a634a908181ae1cc092f89a0d7d5f9fe94f4a",
    "pkt": "8f784a056143fe39c950668743001b1ac86f805fe5664325bc4aa14d06ca3175",
    "txpkt": "cc22fe3371a2edab286b2c3fe56f32c4cf51e3ca0188597c0871bac5e02e3712",
    "ba": "ae81a8228fba0b5a91942129eec0f03993ff82a8eeb097adfc4fdc010ea49b2a",
}
_RESIDENT = "dc37ea2681293c2e9781da8029a9c2777c59f29f8028d48d5a2244ba26c66853"
_DELIVERY = "631c418038164c6c7c827d1caa0baace0ec9e25ab2f8045aad653adb15993961"


class EffectTests(unittest.TestCase):
    def setUp(self):
        self.capture = "synthetic-capture-label"
        self.reference = {}
        self.code = {}
        self.receipts = []
        for index, (op, incoming) in enumerate(_INCOMING.items()):
            body = ("inert-body-fixture:" + op).encode("ascii")
            field = "synthetic-field:" + op
            published = sha256(("inert-publication-fixture:" + op).encode("ascii")).hexdigest()
            if op == "txcheck":
                published = _RESIDENT
            elif op == "pkt":
                published = incoming  # Exercise an equal pair, not a claim about pkt.
            self.reference[op] = NominalReference(field, incoming, published, sha256(body).hexdigest())
            self.code[op] = CodeSlices(self.capture, body, body)
            p = Position(self.capture, op, "synthetic-invocation:" + op, 10 + index * 30)
            self.receipts += [
                ImplementationEntry(p, incoming),
                FieldPublication(replace(p, ordinal=p.ordinal + 4), field, published, True),
                ImplementationReturn(replace(p, ordinal=p.ordinal + 8)),
            ]
        self.entry, self.pub, self.ret = self.receipts[:3]

    def evaluate(self, **overrides):
        args = dict(capture=self.capture, reference=self.reference, code=self.code, receipts=self.receipts)
        args.update(overrides)
        return check(**args)

    def with_event(self, i, event):
        return self.receipts[:i] + [event] + self.receipts[i + 1:]

    def test_complete_capture_checks_all_four_and_emits_only_safe_summary(self):
        # Collection order is immaterial; measured ordinals define membership.
        result = self.evaluate(receipts=reversed(self.receipts))
        rows = result["operations"]
        self.assertEqual(set(rows), set(_INCOMING))
        text = json.dumps(result)
        self.assertNotIn(self.capture, text)
        for op, row in rows.items():
            with self.subTest(op=op):
                ref = self.reference[op]
                self.assertEqual(row["incoming_digest"], _INCOMING[op])
                self.assertEqual(row["published_digest"], ref.published_digest)
                self.assertEqual(row["source_sha256"], sha256(self.code[op].source).hexdigest())
                self.assertEqual(row["captured_sha256"], row["source_sha256"])
                self.assertIs(row["bytes_preserved"], True)
                self.assertEqual(row["publication_count"], 1)
                self.assertIs(row["cpu_local"], True)
                self.assertIs(row["inside_implementation"], True)
                self.assertNotIn(ref.field, text)
                self.assertNotIn("synthetic-invocation:" + op, text)
                self.assertNotIn(self.code[op].source.decode("ascii"), text)
        self.assertEqual(rows["txcheck"]["published_digest"], _RESIDENT)
        self.assertNotEqual(rows["txcheck"]["incoming_digest"], _RESIDENT)

    def test_missing_or_extra_publication_is_not_a_pass(self):
        with self.assertRaisesRegex(EvidenceError, "exactly one resource publication"):
            self.evaluate(receipts=self.receipts[:1] + self.receipts[2:])
        # An additional publication must count even if it has a different field.
        for field in (self.pub.field, "unexpected-field-label"):
            with self.subTest(field=field):
                extra = replace(self.pub, at=replace(self.pub.at, ordinal=self.pub.at.ordinal + 1), field=field)
                with self.assertRaisesRegex(EvidenceError, "exactly one resource publication"):
                    self.evaluate(receipts=self.receipts + [extra])

    def test_actual_boundary_roles_are_required(self):
        with self.assertRaisesRegex(EvidenceError, "one implementation entry and return"):
            self.evaluate(receipts=self.receipts[:2] + self.receipts[3:])
        with self.assertRaisesRegex(EvidenceError, "not a normalized"):
            self.evaluate(receipts=self.with_event(2, ("mailbox-return",)))

    def test_publication_must_be_strictly_inside_bracket(self):
        start, end = self.entry.at.ordinal, self.ret.at.ordinal
        for ordinal in (start - 1, start, end, end + 1):
            with self.subTest(ordinal=ordinal), self.assertRaises(EvidenceError):
                pub = replace(self.pub, at=replace(self.pub.at, ordinal=ordinal))
                self.evaluate(receipts=self.with_event(1, pub))

    def test_no_borrowed_capture_or_invocation(self):
        other_invocation = self.receipts[3].at.invocation
        for i, changes, error in (
            (1, {"capture": "another-capture-label"}, "another capture"),
            (1, {"invocation": other_invocation}, "different invocations"),
            (2, {"invocation": other_invocation}, "different invocations"),
        ):
            with self.subTest(i=i, changes=changes), self.assertRaisesRegex(EvidenceError, error):
                event = replace(self.receipts[i], at=replace(self.receipts[i].at, **changes))
                self.evaluate(receipts=self.with_event(i, event))
        repeated = [replace(e, at=replace(e.at, invocation=self.entry.at.invocation))
                    for e in self.receipts[3:6]]
        with self.assertRaisesRegex(EvidenceError, "token reused across operations"):
            self.evaluate(receipts=self.receipts[:3] + repeated + self.receipts[6:])

    def test_explicit_cpu_local_token_for_that_operation(self):
        for changes, error in (
            ({"cpu_local": False}, "CPU-local"),
            ({"cpu_local": 1}, "CPU-local"),
            ({"field": self.reference["pkt"].field}, "wrong field token"),
        ):
            with self.subTest(changes=changes), self.assertRaisesRegex(EvidenceError, error):
                self.evaluate(receipts=self.with_event(1, replace(self.pub, **changes)))

    def test_incoming_and_published_digests_have_separate_pins(self):
        wrong_input = replace(self.entry, incoming_digest=_INCOMING["pkt"])
        with self.assertRaisesRegex(EvidenceError, "incoming digest mismatch"):
            self.evaluate(receipts=self.with_event(0, wrong_input))
        guessed_identity = replace(self.pub, published_digest=self.entry.incoming_digest)
        with self.assertRaisesRegex(EvidenceError, "published digest mismatch"):
            self.evaluate(receipts=self.with_event(1, guessed_identity))
        unpinned = dict(self.reference, txcheck=replace(self.reference["txcheck"], published_digest=""))
        with self.assertRaisesRegex(EvidenceError, "reference published.*canonical"):
            self.evaluate(reference=unpinned)

    def test_code_must_be_preserved_from_the_pinned_source(self):
        slices = self.code["txcheck"]
        other = slices.captured[:-1] + b"!"
        for changes, error in (
            ({"captured": other}, "bytes changed"),
            ({"source": other, "captured": other}, "source code hash mismatch"),
            ({"captured": b""}, "nonempty code bytes"),
            ({"capture": "another-capture-label"}, "for this capture"),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(EvidenceError, error):
                self.evaluate(code=dict(self.code, txcheck=replace(slices, **changes)))

    def test_no_partial_or_out_of_scope_pass(self):
        short = {op: pin for op, pin in self.reference.items() if op != "ba"}
        with self.assertRaisesRegex(EvidenceError, "exactly the four"):
            self.evaluate(reference=short)
        scalar = replace(self.pub, at=replace(self.pub.at, operation="force"))
        with self.assertRaisesRegex(EvidenceError, "out-of-scope operation"):
            self.evaluate(receipts=self.with_event(1, scalar))


class DeliveryAnchorTests(unittest.TestCase):
    def setUp(self):
        # These are projections of known keys, not complete archives.
        sides = ("parent", "child")
        self.wire = dict(delivery=_DELIVERY, physical=False, one_guest_per_side=True, cohorts={
            side: {op: {"value_digest": digest} for op, digest in _INCOMING.items()} for side in sides
        })
        self.wait = dict(delivery=_DELIVERY, physical=False, cohorts={
            side: {"setter_input": _INCOMING["txcheck"], "resident_value": _RESIDENT} for side in sides
        })

    def test_archives_only_anchor_the_observed_digests(self):
        anchors = delivery_anchors(wire=self.wire, wait=self.wait)
        expected = {op: {"incoming_digest": digest} for op, digest in _INCOMING.items()}
        expected["txcheck"]["resident_digest"] = _RESIDENT
        self.assertEqual(anchors, expected)

    def test_archives_must_pair_and_agree_on_incoming_digest(self):
        with self.assertRaisesRegex(EvidenceError, "assigned offline delivery"):
            delivery_anchors(wire=self.wire, wait=dict(self.wait, physical=True))
        self.wait["cohorts"]["child"]["setter_input"] = _INCOMING["ba"]
        with self.assertRaisesRegex(EvidenceError, "WIRE/WAIT input mismatch"):
            delivery_anchors(wire=self.wire, wait=self.wait)


if __name__ == "__main__":
    unittest.main()
