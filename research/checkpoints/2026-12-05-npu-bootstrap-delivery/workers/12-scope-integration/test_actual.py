"""Required offline qualification: no skips, generated stand-ins, or input writes."""
import copy
import json
import re
import unittest

from actual import EvidenceError, check, classify, read_inputs, txcheck_window


DELETE = object()


def edit(document, path, value):
    if path[0] == "*":
        for side in ("parent", "child"):
            edit(document[side], path[1:], value)
    elif len(path) > 1:
        edit(document[path[0]], path[1:], value)
    elif value is DELETE:
        del document[path[0]]
    else:
        document[path[0]] = value


class ActualEvidence(unittest.TestCase):
    def test_check(self):
        summary = check()
        self.assertIs(summary["accepted"], True)
        checks = summary["checks"]
        self.assertIn("compiled provider", checks["provider"][0])
        self.assertEqual(checks["dispatches"][0], {"parent": 6, "child": 6})
        self.assertEqual(checks["boot"][0], "separate reset fixture")
        self.assertEqual(checks["fresh_registration_writes"][0], 0)
        self.assertEqual(checks["loader"][0], {"checked": 3, "rejected": 5})
        self.assertEqual(checks["production"][0], "comparator only")
        self.assertEqual(checks["physical_endpoint"][0], "not observed")
        self.assertEqual(checks["device_retirement"][0], "not established")
        receipt = checks["command_returns"][0]
        self.assertEqual(receipt["commands_by_cohort"], checks["dispatches"][0])
        self.assertEqual(receipt["post_reply_source_reads"]["observed_count"], 0)
        self.assertEqual(receipt["physical_retirement"], "not established")
        self.assertTrue(json.dumps(summary, allow_nan=False))

    def test_fail_closed_on_actual_metadata_edits(self):
        reports, pair, images = read_inputs()
        both = ("DELIVERY", "cohorts", "*")
        child = ("DELIVERY", "cohorts", "child")
        bad_case = ("LOADER_OBS", "cases", "mixed-code")
        code_child = reports["DELIVERY"]["cohorts"]["child"]["pre"]["code"]["sha256"]
        raw_child = reports["LOADER_OBS"]["cases"]["candidate"]["input_data"]
        cases = (
            ("fixture is not compiled provider", ("DELIVERY", "fixture_sequence_sent"), True,
             "DELIVERY.fixture_sequence_sent"),
            ("integer cannot stand for false", ("DELIVERY", "physical"), 0, "DELIVERY.physical"),
            ("a branch without link", both + ("host", "provider_call", "call_word"), 0x17ffff61,
             ".provider_call: AArch64 BL"),
            ("pin without executed entry", both + ("host", "entries", 1), DELETE, ".host.entries"),
            ("caller did not resume at the link", both + ("host", "caller_resume", 0), 302005476,
             ".host.caller_resume"),
            ("endpoint claim", both + ("host", "endpoint_entered"), True, ".host.endpoint_entered"),
            ("missing sixth dispatch", child + ("requests", 5), DELETE, ".requests: count"),
            ("lookup not observed", both + ("requests", 0, "events", 3), DELETE, ".band0.events"),
            ("recorded instruction differs from CODE", both + ("requests", 0, "dispatch", "word"),
             38273, ".band0.dispatch"),
            ("fresh registration write", child + ("table", "txcheck", "writes"), [["write"]], ".child.table"),
            ("unrecognized retirement asserted", ("DELIVERY", "physical_retirement"), True, "DELIVERY: keys"),
            ("fixture reset claimed to be provider", ("BOOT", "fixture_producer"), False,
             "BOOT.fixture_producer"),
            ("second parked sample missing", ("BOOT", "cohorts", "parent", "samples", 1), DELETE,
             "BOOT.parent"),
            ("raw DATA passed off as initialized", ("BOOT", "cohorts", "child", "pre", "runtime_data", "sha256"),
             raw_child, "BOOT.child"),
            ("reject published state", bad_case + ("measurements", "published"), True, "LOADER_OBS.cases.mixed-code"),
            ("reject changed destination", bad_case + ("copied",), code_child, "LOADER_OBS.cases.mixed-code"),
            ("production promoted", ("PRODUCTION", "production_selected"), True, "PRODUCTION.production_selected"),
            ("experimental CODE is not shipping", ("PRODUCTION", "raw", "CODE.bin"), code_child, "PRODUCTION.raw"),
            ("missing required report", ("LOADER_OBS",), DELETE, "reports: keys"),
        )
        for label, path, value, failure in cases:
            with self.subTest(label=label):
                metadata = copy.deepcopy(reports)
                edit(metadata, path, value)
                with self.assertRaisesRegex(EvidenceError, re.escape(failure)):
                    classify(metadata, pair, images)

        # The same events with the same digests on both sides are not sufficient.
        metadata = copy.deepcopy(reports)
        for run in metadata["DELIVERY"]["cohorts"].values():
            t = run["timeline"]
            wait = t.index(["wait", 2214609418, 100])
            reply = t.index(["reply", 32, 3])
            t[wait], t[reply] = t[reply], t[wait]
        with self.assertRaisesRegex(EvidenceError, r"\.timeline/32"):
            classify(metadata, pair, images)


class PureControl(unittest.TestCase):
    def test_txcheck_return_order(self):
        token = "a" * 64  # Opaque metadata only; not a memory value or a request.
        observe = [["submit", 32, 3], ["store", 2214650656, token], ["guest-reply", 32, 2214873022],
                   ["mailbox-return", 32, 7], ["wait", 2214609418, 100], ["builder-read", 2214612758, token],
                   ["reply", 32, 3]]
        txcheck_window(observe, token)
        for lhs, rhs in ((3, 4), (5, 6)):
            with self.subTest(transpose=(lhs, rhs)):
                edit_only = observe[:]
                edit_only[lhs], edit_only[rhs] = edit_only[rhs], edit_only[lhs]
                with self.assertRaisesRegex(EvidenceError, "TXcheck window"):
                    txcheck_window(edit_only, token)


if __name__ == "__main__":
    unittest.main()
