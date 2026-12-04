"""Hand-specified certificate claims and expected states; no generated oracle or emulator."""

import io
import json
import re
import sys
import unittest
from unittest.mock import patch

from rx_id_pop_history import CertificateError, check_certificate, load_certificate, main


A, B = 0, 0x107
MAX = 0xFFFFFFFF
# Independent literals for the two selected port IDs. Nothing imported from the model.
MMIO = {
    3: (0x1EC0300C, 0x1EC0318C, 0x1EC0320C),
    31: (0x1EC0307C, 0x1EC031FC, 0x1EC0327C),
}


def event(kind, hart, **claims):
    return dict(kind=kind, hart=hart, **claims)


def issue(hart, port=3):
    read, request, _ = MMIO[port]
    return event("issue", hart, request_addr=request, request_value={A: 0x40, B: 0x740}[hart],
                 read_addr=read)


def grant(hart, port=3, readback=0):
    return event("grant", hart, read_addr=MMIO[port][0], readback=readback)


def release(hart, port=3):
    return event("release", hart, release_addr=MMIO[port][2], release_value={A: 0, B: 0x700}[hart])


def bump(hart, name, before, after):
    return event("counter", hart, name=name, before=before, after=after)


def read_ticket(hart, index, ticket):
    return event("ticket", hart, index=index, ticket=ticket)


def write_cursor(hart, before, after):
    return event("cursor", hart, before=before, after=after)


def ret(hart, empty, ticket, a0):
    return event("return", hart, empty=empty, ticket=ticket, a0=a0)


def shared(events=(), **changes):
    ring = dict(selector=0xA3, limit=4, cursor=3, boundary=1, table=[17, 18, 19, 0xFFFF],
                pop=MAX, stats=dict(pop=MAX, empty=8))
    ring.update(changes)
    return dict(ports=[ring], harts=[dict(hart=A, port=3), dict(hart=B, port=3)], events=list(events))


def contention(first, second):
    # Both reads issued in the same order in either case. Exactly one live ID at slot 3.
    return shared([
        issue(A), issue(B), grant(first), bump(first, "pop", MAX, 0),
        bump(first, "stats_pop", MAX, 0), read_ticket(first, 3, 0xFFFF), write_cursor(first, 3, 0),
        release(first), grant(second, readback=0xF0C33017), ret(first, False, 0xFFFF, MAX),
        bump(second, "stats_empty", 8, 9), release(second), ret(second, True, None, MAX),
    ])


def independent_ports():
    doc = shared([
        issue(A), issue(B, 31), grant(B, 31, 0xF0C33017), grant(A),
        bump(A, "pop", 4, 5), bump(B, "pop", 11, 12), read_ticket(B, 2, 0x8001),
        write_cursor(B, 2, 0), release(B, 31), ret(B, False, 0x8001, 0xFFFF8001),
        read_ticket(A, 3, 0x123), write_cursor(A, 3, 0), release(A), ret(A, False, 0x123, 0x123),
    ], pop=4, stats=None, table=[17, 18, 19, 0x123])
    doc["harts"][1]["port"] = 31
    doc["ports"].append(dict(selector=0xBF, limit=3, cursor=2, boundary=1, table=[32, 33, 0x8001],
                             pop=11, stats=None))
    return doc


def cut(doc, n):
    return dict(doc, events=doc["events"][:n])


class AcceptedHistories(unittest.TestCase):
    def test_alternative_grants_ffff_is_not_empty(self):
        for first, second in ((A, B), (B, A)):
            with self.subTest(first=first):
                result = check_certificate(contention(first, second), require_complete=True)
                self.assertEqual(result["grants"], [dict(hart=first, port=3), dict(hart=second, port=3)])
                self.assertEqual(result["returns"], [
                    dict(hart=first, port=3, empty=False, ticket=65535, a0=4294967295),
                    dict(hart=second, port=3, empty=True, ticket=None, a0=4294967295),
                ])
                self.assertEqual(result["ports"], [dict(port=3, holder=None, cursor=0, pop=0,
                                                        stats=dict(pop=0, empty=9))])

    def test_every_cut_keeps_pending_reads_and_partial_effects(self):
        doc = contention(A, B)
        phases = [("idle", "idle"), ("waiting", "idle"), ("waiting", "waiting"),
                  ("held", "waiting"), ("held", "waiting"), ("held", "waiting"),
                  ("held", "waiting"), ("held", "waiting"), ("released", "waiting"),
                  ("released", "held"), ("idle", "held"), ("idle", "held"),
                  ("idle", "released"), ("idle", "idle")]
        holders = [None, None, None, A, A, A, A, A, None, B, B, B, None, None]
        for n in range(len(doc["events"]) + 1):
            with self.subTest(cut=n):
                result = check_certificate(cut(doc, n))
                self.assertEqual(tuple(h["phase"] for h in result["harts"]), phases[n])
                self.assertEqual(result["complete"], n in (0, 13))
                self.assertEqual(result["grants"], [dict(hart=A, port=3), dict(hart=B, port=3)][:
                    0 if n < 3 else 1 if n < 9 else 2])
                self.assertEqual(len(result["returns"]), 0 if n < 10 else 1 if n < 13 else 2)
                self.assertEqual(result["ports"][0], dict(
                    port=3, holder=holders[n], cursor=3 if n < 7 else 0, pop=MAX if n < 4 else 0,
                    stats=dict(pop=MAX if n < 5 else 0, empty=8 if n < 11 else 9)))

    def test_two_live_tickets_serialized_by_grant_not_issue(self):
        for first, second in ((A, B), (B, A)):
            with self.subTest(first=first):
                cert = shared([
                    issue(A), issue(B), grant(first), bump(first, "pop", 41, 42),
                    read_ticket(first, 3, 0xFFFF), write_cursor(first, 3, 0), release(first),
                    ret(first, False, 0xFFFF, MAX), grant(second), bump(second, "pop", 42, 43),
                    read_ticket(second, 0, 0x123), write_cursor(second, 0, 1), release(second),
                    ret(second, False, 0x123, 0x123),
                ], pop=41, stats=None, boundary=2, table=[0x123, 18, 19, 0xFFFF])
                report = check_certificate(cert, require_complete=True)
                self.assertEqual([(r["hart"], r["ticket"]) for r in report["returns"]],
                                 [(first, 65535), (second, 291)])
                self.assertEqual(report["ports"], [dict(port=3, holder=None, cursor=1, pop=43, stats=None)])

    def test_disjoint_ports_can_both_be_held(self):
        doc = independent_ports()
        prefix = check_certificate(cut(doc, 4))
        self.assertEqual([(p["port"], p["holder"], p["pop"]) for p in prefix["ports"]],
                         [(3, A, 4), (31, B, 11)])
        result = check_certificate(doc, require_complete=True)
        self.assertEqual(result["returns"], [
            dict(hart=B, port=31, empty=False, ticket=32769, a0=4294934529),
            dict(hart=A, port=3, empty=False, ticket=291, a0=291),
        ])
        self.assertEqual(result["ports"], [dict(port=3, holder=None, cursor=0, pop=5, stats=None),
                                          dict(port=31, holder=None, cursor=0, pop=12, stats=None)])

    def test_uint16_wrap_and_subsequent_call_on_same_hart(self):
        doc = shared([
            issue(A), grant(A), bump(A, "pop", MAX, 0), read_ticket(A, 65535, 0x8000),
            write_cursor(A, 65535, 0), release(A), ret(A, False, 0x8000, 0xFFFF8000),
            issue(A), grant(A), release(A), ret(A, True, None, MAX),
        ], limit=65536, cursor=65535, stats=None, table=[0] * 65535 + [0x8000])
        result = check_certificate(doc, require_complete=True)
        self.assertEqual([(r["empty"], r["a0"]) for r in result["returns"]],
                         [(False, 4294934528), (True, 4294967295)])
        self.assertEqual(result["ports"], [dict(port=3, holder=None, cursor=0, pop=0, stats=None)])

    def test_empty_at_wrap_has_no_cursor_store(self):
        result = check_certificate(shared([issue(A), grant(A), release(A), ret(A, True, None, MAX)],
                                          boundary=0, stats=None), require_complete=True)
        self.assertEqual(result["ports"], [dict(port=3, holder=None, cursor=3, pop=MAX, stats=None)])


class RefusedCertificates(unittest.TestCase):
    def assert_refuses_claim(self, doc, n, claim, reason):
        # A single inert bad claim after a legal prefix. Nothing drives a hart or models
        # the effect of the rejected claim. Check that rejection is at that row.
        prefix = cut(doc, n)
        check_certificate(prefix)
        candidate = dict(prefix, events=prefix["events"] + [claim])
        with self.assertRaisesRegex(CertificateError, rf"events\[{n}\].*{re.escape(reason)}"):
            check_certificate(candidate)

    def test_illegal_transitions_and_incorrect_claims(self):
        doc = contention(A, B)
        cases = [
            (0, grant(A), "waiting read"),
            (0, dict(issue(A), request_value=0x740), "request_value"),
            (0, dict(issue(A), hart=1), "unconfigured hart"),
            (2, issue(B), "outstanding call"),
            (3, grant(B), "port is held"),
            (3, bump(B, "pop", MAX, 0), "requires this hart's grant"),
            (3, release(B), "requires this hart's grant"),
            (3, release(A), "before protected actions"),
            (3, bump(A, "pop", MAX, 1), "after"),
            (3, bump(A, "pop", 0, 1), "before"),
            (3, bump(A, "stats_pop", MAX, 0), "name"),
            (5, read_ticket(A, 0, 0xFFFF), "index"),
            (5, read_ticket(A, 3, 0x123), "ticket"),
            (6, write_cursor(A, 3, 1), "after"),
            (7, dict(release(A), release_value=0x700), "release_value"),
            (7, ret(A, False, 0xFFFF, MAX), "return requires release"),
            (9, ret(A, False, 0xFFFF, 0xFFFF), "a0"),
            (9, ret(A, True, None, MAX), "empty"),
            (10, read_ticket(B, 0, 17), "expected protected action"),
            (12, ret(B, False, 0xFFFF, MAX), "empty"),
        ]
        for n, claim, reason in cases:
            with self.subTest(cut=n, claim=claim):
                self.assert_refuses_claim(doc, n, claim, reason)

    def test_port_selection_rejects_cross_port_address_and_mask_alias(self):
        doc = independent_ports()
        self.assert_refuses_claim(doc, 1, issue(B, 3), "request_addr")
        self.assert_refuses_claim(doc, 2, grant(B, 3), "read_addr")
        self.assert_refuses_claim(doc, 8, release(B, 3), "release_addr")
        doc["ports"][1]["selector"] = 0xC3
        with self.assertRaisesRegex(CertificateError, "duplicate masked port ID"):
            check_certificate(cut(doc, 0))

    def test_malformed_event_entries_are_not_coerced(self):
        doc = contention(A, B)
        missing = issue(A)
        del missing["read_addr"]
        cases = [
            (0, None, "event object"), (0, {"kind": [], "hart": A}, "event kind"),
            (0, missing, "wrong fields"), (0, dict(issue(A), readback=0), "wrong fields"),
            (0, dict(issue(A), hart=False), "uint32"), (0, dict(issue(A), hart=0.0), "uint32"),
            (2, grant(A, readback=True), "uint32"), (2, grant(A, readback=2**32), "uint32"),
            (3, bump(A, "fake", MAX, 0), "unknown counter"),
            (9, ret(A, 0, 0xFFFF, MAX), "boolean"), (9, ret(A, False, -1, MAX), "uint16"),
            (9, ret(A, False, 0xFFFF, -1), "uint32"),
        ]
        for n, claim, reason in cases:
            with self.subTest(claim=claim):
                self.assert_refuses_claim(doc, n, claim, reason)

    def test_bad_configuration(self):
        for changes, reason in [
            (dict(limit=0), "limit must"), (dict(table=[0]), "exactly limit"),
            (dict(cursor=4), "below limit"), (dict(boundary=4), "below limit"),
            (dict(stats=False), "expected an object"),
            (dict(boundary=2, table=[7, 0, 0, 7]), "duplicate live ticket"),
        ]:
            with self.subTest(changes=changes), self.assertRaisesRegex(CertificateError, reason):
                check_certificate(shared(**changes))
        doc = shared()
        doc["harts"][1]["hart"] = 0x100
        with self.assertRaisesRegex(CertificateError, "different low bytes"):
            check_certificate(doc)

    def test_strict_json_decoder(self):
        for source, reason in [(' {"ports":[{"limit":4,"limit":4}]} ', "duplicate member"),
                               ('{"a":NaN}', "invalid numeric constant"),
                               ('{"a":Infinity}', "invalid numeric constant"),
                               ('{} {}', "JSON")]:
            with self.subTest(source=source), self.assertRaisesRegex(CertificateError, reason):
                load_certificate(io.StringIO(source))

    def test_cli_prefix_vs_complete_policy(self):
        text = json.dumps(shared([issue(A)]))
        for argv, wanted in [(["-"], 0), (["--require-complete", "-"], 1)]:
            out, err = io.StringIO(), io.StringIO()
            with patch.object(sys, "stdin", io.StringIO(text)), patch.object(sys, "stdout", out), \
                    patch.object(sys, "stderr", err):
                status = main(argv)
            self.assertEqual(status, wanted)
            if wanted == 0:
                report = json.loads(out.getvalue())
                self.assertFalse(report["complete"])
                self.assertEqual(report["harts"][0]["phase"], "waiting")
                self.assertEqual(err.getvalue(), "")
            else:
                self.assertEqual(out.getvalue(), "")
                self.assertIn("outstanding calls", err.getvalue())


if __name__ == "__main__":
    unittest.main()
