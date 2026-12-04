"""Independent literals from s2/s3/s4/s6, plus explicitly synthetic V2 inputs."""
from copy import deepcopy
import struct
import unittest

from retail_vs_control import analyze, summarize_wire


SET_WORDS = (0x14, 24, 0, 0, 0, 0)
GET_WORDS = (0x33, 0, 0x76543210)
GET_REPLY = (0x33, 0, 0)


def payload(words):
    return b"".join(struct.pack("<I", w) for w in words).hex()


def request(serial, words, *, incoming=1, returned=7, reply=None):
    return {"serial": serial, "request_hex": payload(words), "byte_count": 4 * len(words),
            "request_flags": incoming, "returned_flags": returned,
            "reply_hex": None if reply is None else payload(reply)}


def instruction(t, pc):
    return {"kind": "pc", "t": t, "pc": pc}


def mem(t, kind, pc, address, size, value):
    return {"kind": kind, "t": t, "pc": pc, "address": address, "size": size, "value": value}


def callback(row, begin, end, events):
    row["trace"] = {"hart": 0, "begin": begin, "end": end, "events": events}
    return row


def retail_writes():
    return [mem(11, "write", 0x8400E232, 0x3E9046F5, 1, 1),
            mem(12, "write", 0x8400E23A, 0x3E9046EC, 4, 0),
            mem(13, "write", 0x8400E242, 0x3E9046F0, 4, 0),
            mem(14, "write", 0x8400E24A, 0x3E9046F9, 1, 0),
            mem(15, "write", 0x8400E256, 0x3E9046F8, 1, 0),
            mem(16, "write", 0x8400E25E, 0x3E9046FA, 1, 0)]


def retail_reads(f7=1, e8=0, f6=1):
    return [mem(31, "read", 0x8400D81A, 0x3E9046F7, 1, f7),
            mem(32, "read", 0x8400D81E, 0x3E9046E8, 4, e8),
            mem(33, "read", 0x8400D824, 0x3E9046F6, 1, f6)]


def only(row, **extra):
    return analyze(dict(exchanges=[row], **extra))["exchanges"][0]


class Retail(unittest.TestCase):
    def test_family_and_shared_inode_landmarks_are_not_set4(self):
        set0 = callback(request(1, (0x10, 0, 0)), 1, 10,
                        [instruction(2, 0x8400E084), instruction(3, 0x8400E11C)])
        set2 = callback(request(2, (0x12, 24, 0, 0, 0, 0)), 10, 20,
                        [instruction(11, 0x8400E084), mem(12, "write", 0x8400E178, 0x3E9046EC, 4, 1),
                         mem(13, "write", 0x8400E180, 0x3E9046F0, 4, 1)])
        set4_header_only = callback(request(3, SET_WORDS), 20, 30,
                                    [instruction(21, 0x8400E084), instruction(22, 0x8400E0A0)])
        r = analyze({"exchanges": [set0, set2, set4_header_only]})
        a, b, c = r["exchanges"]
        self.assertEqual([x["wire"]["family_hint"] for x in (a, b, c)], ["0x1x"] * 3)
        self.assertEqual([x["wire"]["low_nibble"] for x in (a, b, c)], [0, 2, 4])
        self.assertEqual(b["wire"]["class"], "retail-set2")
        self.assertEqual(c["wire"]["class"], "retail-set4")
        self.assertEqual(a["trace"]["other_set_landmarks"], {"SET0-fill": ["0x8400e11c"]})
        self.assertIn("SET2-init", b["trace"]["other_set_landmarks"])
        for x in (a, b, c):
            self.assertEqual(x["trace"]["shared_entries"], ["0x8400e084"])
            self.assertEqual(x["trace"]["set4_arm"], "unknown")
        self.assertEqual(r["coverage"]["callbacks_with_any_pc"], 3)
        self.assertEqual(r["coverage"]["ordered_stop_enable_stores"], 0)

    def test_set4_real_landmarks_width_values_and_order(self):
        row = callback(request(1, SET_WORDS), 9, 20, retail_writes())
        r = only(row)
        self.assertEqual(r["trace"]["set4_arm"], "observed")
        self.assertEqual(r["trace"]["stop_enable_stores"]["matched_pcs"],
                         ["0x8400e232", "0x8400e23a", "0x8400e242"])
        self.assertEqual(r["trace"]["set4_all_stores"]["ordered"], "observed")
        row["trace"]["events"] = retail_writes()[:3]
        r = only(row)["trace"]
        self.assertEqual(r["stop_enable_stores"]["ordered"], "observed")
        self.assertEqual(r["set4_all_stores"]["ordered"], "unknown")
        for key, new in (("size", 1), ("address", 0x3E9046F0), ("value", 1)):
            with self.subTest(key=key):
                row["trace"]["events"] = retail_writes()
                row["trace"]["events"][1][key] = new
                self.assertEqual(only(row)["trace"]["stop_enable_stores"]["ordered"], "inconsistent")
        a, b, c = retail_writes()[:3]
        a["t"], b["t"] = b["t"], a["t"]
        row["trace"]["events"] = [b, a, c]
        self.assertEqual(only(row)["trace"]["stop_enable_stores"]["ordered"], "inconsistent")

    def test_right_writes_without_pcs_do_not_qualify(self):
        events = retail_writes()
        for e in events:
            e.pop("pc")  # missing key as well as explicit null are valid
        events[0]["pc"] = None
        r = only(callback(request(1, SET_WORDS), 9, 20, events))
        self.assertEqual(r["transport_observation"], "wait-done-flag")
        self.assertEqual(r["trace"]["set4_arm"], "unknown")
        self.assertEqual(r["trace"]["stop_enable_stores"]["ordered"], "unknown")
        self.assertEqual(r["trace"]["set4_all_stores"]["matching_tuples_without_pc"], 6)
        self.assertEqual(r["trace"]["events_without_pc"], 6)

    def test_do_not_stitch_callback_windows_or_harts(self):
        a = callback(request(1, SET_WORDS), 9, 12, retail_writes()[:1])
        b = callback(request(2, SET_WORDS), 12, 20, retail_writes()[2:])
        both = analyze({"exchanges": [a, b]})
        self.assertEqual(both["coverage"]["ordered_stop_enable_stores"], 0)
        a["trace"]["events"][0]["hart"] = 1
        with self.assertRaises(ValueError):
            analyze({"exchanges": [a, b]})

    def test_get3_returns_unmodified_e8_or_boolean_and_needs_reads(self):
        cases = [(1, 0, 1, 0), (0, 0x80000000, 1, 0x80000001),
                 (9, 0x120, 0, 0x121), (2, 0x12, 3, 0x12), (0, 1, 0, 1)]
        for f7, e8, f6, want in cases:
            with self.subTest(f7=f7, e8=e8, f6=f6):
                row = callback(request(1, GET_WORDS, reply=(0x33, 0, want)), 30, 40, retail_reads(f7, e8, f6))
                r = only(row)
                self.assertEqual(r["trace"]["get3_snapshot"], want)
                self.assertEqual(r["get3_reply_vs_reads"], "agrees")
        row = callback(request(1, GET_WORDS, reply=GET_REPLY), 30, 40, retail_reads(e8=2))
        self.assertEqual(only(row)["get3_reply_vs_reads"], "differs")
        for e in row["trace"]["events"]:
            e["pc"] = None
        r = only(row)
        self.assertEqual(r["captured_reply"]["word2"], 0)
        self.assertIsNone(r["trace"]["get3_snapshot"])
        self.assertEqual(r["trace"]["get3_arm"], "unknown")

    def test_other_get_selector_and_nowait_flag(self):
        probe = (0x3F, 0, 0x3143514E, 1, 64, *([0] * 11))
        row = callback(request(1, probe), 1, 10, [instruction(2, 0x8400D7CA)])
        r = only(row)
        self.assertEqual(r["wire"]["class"], "retail-get15-probe")
        self.assertEqual(r["trace"]["get3_arm"], "unknown")
        r = only(request(2, SET_WORDS, incoming=0, returned=6))
        self.assertEqual(r["transport_observation"], "nowait-done-flag")
        self.assertEqual(r["trace"]["stop_enable_stores"]["ordered"], "unknown")
        row = request(3, SET_WORDS)
        row["byte_count"] = 20  # decoder scope, not a claim about firmware rejection
        self.assertEqual(only(row)["wire"]["class"], "unsupported-transport-envelope")


# Test-only schema, reply magic and bridge PC. No compiled V2 offsets or PC
# are available in s1-s8. Exercise the raw decoder without asserting any of these.
LAYOUT = {"header": 0x3F, "api": 0, "version": 2, "reply_magic": 0xA17C0211,
          "ok_status": 0, "bridge_pc": 0x2000,
          "words": {"header": 0, "api": 1, "magic": 2, "version": 3, "bytes": 4,
                    "operation": 5, "nonce_lo": 6, "nonce_hi": 7, "status": 8,
                    "boot_lo": 16, "boot_hi": 17, "sequence": 18, "reserved": 19}}
PRE = {"boot": [0, 7], "session_nonce": [0, 0x1234], "admission_nonce": [0, 0x1234],
       "last_sequence": 2, "bind_status": 0}


def v2(op=2, seq=3, boot_hi=7, nonce_hi=0x1234, body_bytes=80, reserved=0):
    return [0x3F, 0, 0x3243514E, 2, body_bytes, op, 0, nonce_hi, 0,
            0, 0, 0, 0, 0, 0, 0, 0, boot_hi, seq, reserved]


def v2_row(words=None, pre=PRE, reply_status=0):
    p = v2() if words is None else words
    q = p[:]
    q[2], q[8] = 0xA17C0211, reply_status
    r = request(9, p, reply=q)
    r["gate_pre"] = pre
    return r


def bridge(t, pc, op):
    return {"kind": "control-call", "t": t, "pc": pc, "operation": op}


class CheckedControl(unittest.TestCase):
    def test_stop_wire_model_reply_and_measured_bridge_are_separate(self):
        row = v2_row()
        self.assertEqual(only(row)["wire"]["class"], "nqc2-prefix-only")
        r = only(row, control_layout=LAYOUT)
        self.assertEqual(r["wire"]["family_hint"], "0x3x")
        self.assertEqual(r["wire"]["low_nibble"], 15)
        self.assertEqual(r["wire"]["opcode"], 2)
        self.assertEqual(r["v2_gate_model"]["effective_operation"], 2)
        self.assertTrue(r["captured_reply"]["reported_ok"])
        self.assertEqual(r["trace"]["profiled_stop_bridge"], "unknown")
        self.assertEqual(r["trace"]["set4_arm"], "unknown")
        for events, want in ([instruction(11, 0x2000)], "unknown"), ([bridge(11, None, 2)], "unknown"), (
                [bridge(11, 0x2000, 3)], "unknown"), ([bridge(11, 0x2000, 2)], "observed"):
            with self.subTest(events=events):
                r = only(callback(row, 9, 20, events), control_layout=LAYOUT)
                self.assertEqual(r["trace"]["profiled_stop_bridge"], want)
        # Don't suppress an actual retail footprint simply because the wire was V2.
        report = only(callback(row, 9, 20, retail_writes()), control_layout=LAYOUT)
        self.assertEqual(report["trace"]["stop_enable_stores"]["ordered"], "observed")
        self.assertEqual(report["trace"]["profiled_stop_bridge"], "unknown")

    def test_checked_guards_and_echoed_stop_even_for_status_only(self):
        tests = [(v2(seq=2), PRE, "REPLAY", 3), (v2(nonce_hi=9), PRE, "BAD_SESSION", 3),
                 (v2(boot_hi=8), PRE, "BAD_BOOT", 3), (v2(body_bytes=64), PRE, "BAD_MESSAGE", 3),
                 (v2(reserved=1), PRE, "BAD_MESSAGE", 3), (v2(seq=0), PRE, "BAD_MESSAGE", 3),
                 (v2(nonce_hi=0), PRE, "BAD_MESSAGE", 3), (v2(op=4), PRE, "UNSUPPORTED", 3),
                 (v2(), dict(PRE, boot=[0, 0]), "FAULT", 3), (v2(), None, "unknown", None)]
        for words, pre, want, eff in tests:
            with self.subTest(want=want):
                g = only(v2_row(words, pre), control_layout=LAYOUT)["v2_gate_model"]
                self.assertEqual((g["status"], g["effective_operation"]), (want, eff))
        row = callback(v2_row(v2(seq=2), reply_status=5), 9, 20, [bridge(11, 0x2000, 3)])
        report = only(row, control_layout=LAYOUT)
        self.assertEqual(report["captured_reply"]["opcode"], 2)
        self.assertFalse(report["captured_reply"]["reported_ok"])
        self.assertEqual(report["trace"]["profiled_bridge_operations"], [3])
        self.assertEqual(report["trace"]["profiled_stop_bridge"], "unknown")

    def test_adjacent_bind_status_and_failed_bind_reservation(self):
        empty = dict(PRE, session_nonce=[0, 0], admission_nonce=[0, 0], last_sequence=0)
        bind = only(v2_row(v2(op=1, seq=2), empty), control_layout=LAYOUT)
        self.assertEqual(bind["v2_gate_model"]["effective_operation"], 1)
        self.assertTrue(bind["v2_gate_model"]["session_reserved_by_model"])
        failed = only(v2_row(v2(op=1, seq=2), dict(empty, bind_status=5)), control_layout=LAYOUT)
        self.assertEqual(failed["v2_gate_model"]["effective_operation"], 3)
        self.assertTrue(failed["v2_gate_model"]["session_reserved_by_model"])
        unbound = dict(PRE, admission_nonce=[0, 0])
        rejected = only(v2_row(pre=unbound), control_layout=LAYOUT)["v2_gate_model"]
        self.assertEqual((rejected["status"], rejected["last_sequence_after_model"]), ("BAD_SESSION", 3))
        status = only(v2_row(v2(op=3, seq=4)), control_layout=LAYOUT)
        self.assertEqual(status["wire"]["operation"], "STATUS")
        self.assertEqual(status["v2_gate_model"]["effective_operation"], 3)
        self.assertNotEqual(status["wire"]["class"], "retail-get3")
        discovery = only(v2_row(v2(op=0, boot_hi=0, seq=1), PRE), control_layout=LAYOUT)["v2_gate_model"]
        self.assertEqual((discovery["status"], discovery["effective_operation"],
                          discovery["last_sequence_after_model"]), ("OK", 3, 2))

    def test_structural_identity_checked_before_reply_or_gate_claim(self):
        for i in (0, 1, 2):
            p = v2()
            p[i] ^= 1
            with self.subTest(i=i):
                r = only(v2_row(p), control_layout=LAYOUT)
                self.assertNotEqual(r["wire"]["class"], "control-v2")
                self.assertIsNone(r["v2_gate_model"])
        row = v2_row()
        row["reply_hex"] = payload(v2())  # request magic is not a reply
        self.assertEqual(only(row, control_layout=LAYOUT)["captured_reply"]["class"], "unknown")
        q = v2(seq=4)
        q[2] = 0xA17C0211
        row["reply_hex"] = payload(q)
        self.assertEqual(only(row, control_layout=LAYOUT)["captured_reply"]["class"], "unknown")


class WorkerAndCoverage(unittest.TestCase):
    def witness_fixture(self):
        stop = callback(request(1, SET_WORDS), 10, 20, retail_writes())
        get = callback(request(2, GET_WORDS, reply=GET_REPLY), 30, 40, retail_reads())
        worker = {"activation": "original-loop", "hart": 2,
                  "events": [mem(1, "read", 0x8400C9FA, 0x3E9046EC, 4, 1),
                             instruction(2, 0x8400C9FC), instruction(3, 0x8400C9FE),
                             instruction(41, 0x8400CA72),
                             mem(42, "write", 0x8400CA9E, 0x3E904580, 4, 16),
                             instruction(43, 0x8400CB0C), instruction(44, 0x8400CA72)]}
        return {"exchanges": [stop, get], "workers": [worker]}

    def test_old_worker_passes_startup_then_continues(self):
        r = analyze(self.witness_fixture())
        hit, = r["worker_witnesses"]
        self.assertEqual((hit["initial_enable_read_t"], hit["startup_fallthrough_t"]), (1, 3))
        self.assertEqual((hit["post_get_t"], hit["post_get_pc"]), (41, "0x8400ca72"))
        self.assertEqual(hit["post_get_write_pcs"], ["0x8400ca9e"])
        self.assertEqual(r["device_quiescence"], "not-established")

    def test_controls_do_not_promote_missing_pc_or_different_activation(self):
        doc = self.witness_fixture()
        doc["workers"][0]["events"][0]["pc"] = None
        self.assertEqual(analyze(doc)["old_worker_continuation"], "unknown")
        doc = self.witness_fixture()
        worker = doc["workers"][0]
        worker["events"][0]["value"] = 0
        worker["events"] = worker["events"][:2] + [instruction(4, 0x8400C9EE)]
        self.assertEqual(analyze(doc)["old_worker_continuation"], "unknown")
        doc = self.witness_fixture()
        worker = doc["workers"][0]
        early, late = worker["events"][:3], worker["events"][3:]
        worker["events"] = early
        doc["workers"].append(dict(worker, activation="different-instance", events=late))
        self.assertEqual(analyze(doc)["old_worker_continuation"], "unknown")

    def test_aggregate_fixture_keeps_envelope_vs_trace_coverage_separate(self):
        pairs = [(1, 0, "DISCOVER", 1), (8, 1, "BIND", 2), (9, 2, "STOP", 3),
                 (10, 3, "STATUS", 4), (13, 3, "STATUS", 7), (23, 3, "STATUS", 17),
                 (24, 3, "STATUS", 18), (31, 3, "STATUS", 25)]
        w = {"classes": {"api1-NCS2": 55, "api2-NRQ1": 270, "control-v2": 8, "legacy-12": 6},
             "coverage": {"cold-setup": 55, "rro": 270, "control-v2": 8, "native-bootstrap": 6},
             "bootstrap_headers": {"0x10": 5, "0x11": 1}, "outgoing_flags": {"7": 339},
             "transport": {"input_flags": 1}, "unmodeled_non_control_rows": 54,
             "control_operations": {"DISCOVER": 1, "BIND": 1, "STOP": 1, "STATUS": 5},
             "control_pairs": [dict(serial=s, opcode=o, operation=name, sequence=q, bytes=80,
                                    request_epoch=int(o != 0), reply_epoch=1, **{"class": "control-v2"})
                               for s, o, name, q in pairs]}
        report = summarize_wire(w)
        self.assertEqual(report["exchanges"], 339)
        self.assertEqual(report["callback_pc_coverage"], "unknown")
        self.assertEqual([(r["serial"], r["opcode"], r["sequence"]) for r in report["stop_and_adjacent_control"]],
                         [(8, 1, 2), (9, 2, 3), (10, 3, 4)])
        wrong = deepcopy(w)
        wrong["outgoing_flags"]["7"] -= 1
        with self.assertRaises(ValueError):
            summarize_wire(wrong)


if __name__ == "__main__":
    unittest.main()
