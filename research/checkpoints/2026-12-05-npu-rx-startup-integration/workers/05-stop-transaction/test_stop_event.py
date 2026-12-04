"""Synthetic, offline tests only. No fixture is a receipt for the selected run."""

from copy import deepcopy
from hashlib import sha256
import json
import struct
import unittest

import stop_event as c

BOOT = (0x12345678, 0xA1B2C3D4)
NONCE = (0x10293847, 0x71625344)


def frame(n, op=2, seq=3, e=1, re=1, masks=(0, 0, 0), released=0, armed=0):
    nonce = (0x1122, 0x3344) if op == 0 else NONCE
    boot = (0, 0) if op == 0 else BOOT
    q = [63, 0, 0x3243514E, 2, 80, op, e, *nonce, 0, 0, 0, 0, 0, 0, 0, seq, *boot, 0]
    r = [63, 0, 0x3252514E, 2, 80, op, re, *nonce, 0, 39, *masks, released, armed, seq, *BOOT, 0]
    return [n, struct.pack("<20I", *q).hex(), 7, struct.pack("<20I", *r).hex()]


def update(row, side, replacements):
    words = list(struct.unpack("<20I", bytes.fromhex(row[side])))
    for word, value in replacements.items():
        words[word] = value
    row[side] = struct.pack("<20I", *words).hex()


def decode(row):
    return c._control(row[0], bytes.fromhex(row[1]), bytes.fromhex(row[3]), row[2])


def sample(bound=True):
    return {
        "admission": {"active": 0, "closed": 1, "fault": 0, "deferred": [0] * 6},
        "barrier": {"armed": 0, "fault": 0, "prepared": 0, "released": 0, "request": 1,
                    "parked": [0] * 8, "ready": [0] * 8, "drained": [0] * 5},
        "bootstrap": {"failed": 0, "inflight": 0, "magic": 827347778, "retained_mask": 0, "step": 0},
        "cache": dict.fromkeys("count0 count1 rx0 rx1 tx0 tx1".split(), 0),
        "session": {"admission_nonce_match": True, "boot_nonzero": True, "nonce_nonzero": bound,
                    "setup_boot_match": False, "setup_nonce_match": not bound},
        "setup": dict.fromkeys("completed endpoint_base endpoint_bytes failed inflight".split(), 0),
        "worker": dict.fromkeys("feature mode service start".split(), 0),
    }


def fixture(park_during_stop=True):
    def anchor(state, before_seq, after_seq):
        return {"before": deepcopy(state), "after": deepcopy(state),
                "seq_before": {"control": before_seq, "setup": 0},
                "seq_after": {"control": after_seq, "setup": 0}}

    cold, bound = sample(False), sample()
    partial, parked = deepcopy(bound), deepcopy(bound)
    partial["barrier"]["parked"][2] = 1
    parked["barrier"]["parked"] = [1] * 8
    terminal = deepcopy(parked)
    terminal["worker"]["service"] = 1
    changes = [{"at": "8.after", "observed": bound}]
    if park_during_stop:
        changes.append({"at": "9.after", "observed": partial})
    changes += [{"at": "10.before", "observed": parked},
                {"at": "321.after", "observed": deepcopy(terminal)}]
    v2 = {
        1: frame(1, 0, 1, e=0),
        8: frame(8, 1, 2),
        9: frame(9, masks=(4 if park_during_stop else 0, 0, 0)),
        10: frame(10, 3, 4, masks=(255, 0, 0)),
        13: frame(13, 3, 7, masks=(255, 0, 0)),
        23: frame(23, 3, 17, masks=(255, 0, 0)),
        24: frame(24, 3, 18, masks=(255, 0, 0)),
        31: frame(31, 3, 25, masks=(255, 0, 0)),
    }

    def hdr(length, head, api, magic):
        return (struct.pack("<3I", head, api, magic) + bytes(length - 12)).hex()

    native = hdr(12, 16, 0, 0)
    others = iter([(native, native)] * 6 +
                  [(hdr(80, 63, 1, 0x3253434E), hdr(80, 63, 1, 0x3252434E))] * 55 +
                  [(hdr(256, 63, 2, 0x3151524E), hdr(256, 63, 2, 0x3152524E))] * 270)
    rows = []
    for n in range(1, 340):
        if n in v2:
            rows.append(v2[n])
        else:
            q, r = next(others)
            rows.append([n, q, 7, r])
    wire = sha256(json.dumps(rows).encode()).hexdigest()
    owner = deepcopy(c.OWNER_ID)  # schema/labels only; the assertions below are about synthetic data
    owner.update(wire=wire, anchors={"1": anchor(cold, 0, 0), "10": anchor(parked, 3, 4)},
                 changes=changes, terminal=terminal, terminal_sequences={"control": 333, "setup": 333})
    return rows, owner, wire


class StopEvents(unittest.TestCase):
    def test_sparse_stop_has_no_anchor_and_preserves_case_coverage(self):
        for progress in (False, True):
            with self.subTest(park_during_stop=progress):
                rows, owner, wire = fixture(progress)
                original = deepcopy((rows, owner))
                report = c._analyze(rows, owner, wire)
                self.assertEqual((rows, owner), original)
                self.assertEqual(report["coverage"]["semantic_v2_serials"], [1, 8, 9, 10, 13, 23, 24, 31])
                self.assertEqual(report["coverage"]["envelope_only_rows"], 331)
                cases = {obs["serial"]: obs for obs in report["observations"]}
                stop = cases[9]
                self.assertIsNone(stop["direct_owner_sequences"])
                self.assertFalse(stop["owner"]["after"]["anchor_checked"])
                self.assertEqual(stop["owner"]["before"]["basis"], "8.after (change)")
                self.assertEqual(stop["owner"]["after"]["basis"],
                                 "9.after (change)" if progress else "8.after (change)")
                self.assertEqual(stop["reply"]["parked_mask"], 4 if progress else 0)
                self.assertEqual(cases[10]["reply"]["parked_mask"], 255)
                self.assertEqual(cases[10]["direct_owner_sequences"]["seq_before"]["control"], 3)
                self.assertFalse(report["lineage_checks"]["discover_nonce_equals_bind_nonce"])
                self.assertEqual(report["control_checks"]["9"]["effect"], "idempotent-stop-already-closed")
                static = report["static_predicate_cases"]
                self.assertEqual({k: v["drain_fields_reached_by_model"] for k, v in static.items()}, {
                    "first-discovery": [], "first-status": ["INGRESS"], "terminal": ["INGRESS"],
                    "terminal-stale-argument": [],
                })

    def test_exact_envelope_and_echo(self):
        for side, word, value in ((1, 0, 62), (1, 1, 1), (3, 2, 0x3243514E), (3, 3, 1),
                                  (1, 4, 64), (3, 5, 3), (3, 8, 0), (3, 9, 1), (3, 10, 7),
                                  (3, 13, 32), (1, 16, 0), (3, 16, 4), (1, 19, 1)):
            with self.subTest(side=side, word=word):
                row = frame(9)
                update(row, side, {word: value})
                with self.assertRaises(c.EvidenceError):
                    decode(row)
        row = frame(9)
        with self.assertRaisesRegex(c.EvidenceError, "length"):
            decode([*row[:3], row[3] + "00"])
        with self.assertRaisesRegex(c.EvidenceError, "outgoing flags"):
            decode([row[0], row[1], 1, row[3]])

    def test_swapped_identity_even_with_consistent_echo(self):
        start = [decode(frame(1, 0, 1, e=0)), decode(frame(8, 1, 2))]
        for mutations, diagnostic in (
            ({7: BOOT[0], 8: BOOT[1], 17: NONCE[0], 18: NONCE[1]}, "boot lineage"),
            ({7: NONCE[1], 8: NONCE[0]}, "bound nonce lineage"),
        ):
            row = frame(9)
            for side in (1, 3):
                update(row, side, mutations)
            with self.assertRaisesRegex(c.EvidenceError, diagnostic):
                c._lineage(start + [decode(row)])

    def test_stale_request_and_pre_status_sequence(self):
        pre = sample()
        with self.assertRaisesRegex(c.EvidenceError, "stale request epoch"):
            c._callback(decode(frame(9, e=2)), pre, pre)
        with self.assertRaisesRegex(c.EvidenceError, "stale sequence/replay"):
            c._lineage([decode(frame(1, 0, 1, e=0)), decode(frame(8, 1, 2)), decode(frame(9, seq=2))])
        rows, owner, wire = fixture()
        owner["anchors"]["10"]["seq_before"]["control"] = 2
        with self.assertRaisesRegex(c.EvidenceError, "adjacent control sequence"):
            c._analyze(rows, owner, wire)

    def test_fabricated_drain_word_rejected_even_with_matching_mask(self):
        pre, post = sample(), sample()
        post["barrier"]["drained"][3] = 1
        pair = decode(frame(9, masks=(0, 0, 1 << 3)))
        c._reply_snapshot(9, pair.reply, post["barrier"])  # mask agreement alone would pass
        with self.assertRaisesRegex(c.EvidenceError, "unsupported barrier drained change"):
            c._callback(pair, pre, post)
        pre["barrier"]["drained"][3] = 2  # a non-matching word is invisible in the mask
        with self.assertRaisesRegex(c.EvidenceError, "unexpected selected drain word"):
            c._selected_state(pre, "9.before", True)

    def test_mailbox_only_is_not_completion(self):
        rows, owner, wire = fixture()
        for no_owner in (None, {**owner, "anchors": {}}):
            with self.assertRaises(c.EvidenceError):
                c._analyze(rows, no_owner, wire)
        report = c._analyze(rows, owner, wire)
        self.assertTrue(report["control_checks"]["10"]["workers_parked_by_words"])
        self.assertTrue(report["control_checks"]["10"]["closed_active_zero_at_both_samples"])
        self.assertFalse(report["control_checks"]["10"]["reclaimable_by_words"])
        self.assertFalse(report["physical_drain_verified"])
        self.assertFalse(report["reclaim_or_restart_authorized"])

    def test_disjoint_owner_streams_are_not_joined(self):
        rows, owner, wire = fixture()
        with self.assertRaisesRegex(c.EvidenceError, "owner/wire digest mismatch"):
            c._analyze(rows, {**owner, "wire": "ab" * 32}, wire)
        with self.assertRaisesRegex(c.EvidenceError, "owner identity/observer mismatch: code"):
            c._analyze(rows, {**owner, "code": "cd" * 32}, wire)
        with self.assertRaisesRegex(c.EvidenceError, "owner identity/observer mismatch: fields"):
            c._analyze(rows, {**owner, "fields": {**owner["fields"], "barrier": 0}}, wire)
        left, right = sample(), sample()
        left["barrier"]["parked"] = [1, 1, 1, 1, 0, 0, 0, 0]
        right["barrier"]["parked"] = [0, 0, 0, 0, 1, 1, 1, 1]
        for state, mask in ((left, 15), (right, 240)):
            c._callback(decode(frame(9, masks=(mask, 0, 0))), state, state)
            self.assertFalse(c._predicate(state["barrier"], 1)["workers_parked_by_words"])
            with self.assertRaisesRegex(c.EvidenceError, "reply parked_mask"):
                c._callback(decode(frame(9, masks=(255, 0, 0))), state, state)
        # Even on fully parked static inputs, disjoint domain subsets are not one witness.
        for words in ([1, 1, 0, 0, 0], [0, 0, 1, 1, 1]):
            state = sample()["barrier"]
            state.update(parked=[1] * 8, drained=words)
            self.assertFalse(c._predicate(state, 1)["reclaimable_by_words"])

    def test_first_close_running_increments_only_request_and_closes(self):
        pre = sample()
        pre["admission"].update(closed=0, active=2)
        # This synthetic state has old-generation acknowledgements while running epoch 1.
        pre["barrier"].update(released=1, prepared=1, armed=1, parked=[1] * 8,
                              ready=[1] * 8, drained=[1] * 5)
        post = deepcopy(pre)
        post["admission"]["closed"] = 1
        post["barrier"]["request"] = 2
        pair = decode(frame(9, re=2, released=1, armed=1))
        finding = c._callback(pair, pre, post)
        self.assertEqual(finding["effect"], "first-close-running-epoch")
        self.assertFalse(finding["closed_active_zero_at_both_samples"])
        self.assertFalse(c._predicate(post["barrier"], 2)["reclaimable_by_words"])
        stale_masks = decode(frame(9, re=2, released=1, armed=1, masks=(255, 255, 31)))
        with self.assertRaisesRegex(c.EvidenceError, "reply parked_mask"):
            c._callback(stale_masks, pre, post)
        post["admission"]["active"] = 0
        with self.assertRaisesRegex(c.EvidenceError, "unsupported admission active change"):
            c._callback(pair, pre, post)
        closed = sample()
        bumped = deepcopy(closed)
        bumped["barrier"]["request"] = 2
        with self.assertRaisesRegex(c.EvidenceError, "incorrect closed/request transition"):
            c._callback(decode(frame(9, re=2)), closed, bumped)

    def test_sparse_order_anchor_and_terminal_are_checked(self):
        _, owner, wire = fixture()
        for modify, diagnostic in (
            (lambda g: g["changes"].insert(0, g["changes"][0]), "out-of-order owner change"),
            (lambda g: g["anchors"]["10"]["after"]["cache"].update(rx0=1), "disagrees with anchor"),
            (lambda g: g["terminal"]["worker"].update(service=0), "disagrees with terminal"),
            (lambda g: g["changes"][0]["observed"]["barrier"]["drained"].__setitem__(0, False), "invalid vector"),
        ):
            bad = deepcopy(owner)
            modify(bad)
            with self.assertRaisesRegex(c.EvidenceError, diagnostic):
                c._timeline(bad, wire)

    def test_selected_public_path_rejects_stand_ins(self):
        rows, owner, _ = fixture()
        with self.assertRaisesRegex(c.EvidenceError, "SHA-256 not on the selected allowlist"):
            c.check_selected(json.dumps(rows).encode(), json.dumps(owner).encode())
        with self.assertRaisesRegex(c.EvidenceError, "duplicate key"):
            c._json(b'{"wire":"a","wire":"b"}', "owner")


if __name__ == "__main__":
    unittest.main()
