"""Opt-in integration against the published service; imports no fixture by default."""
from copy import deepcopy
import json
import os
import unittest

from w24_capture import CASES, CaptureReport, actual_inputs
from w24_history import PUBLIC, ROUTE, TraceError, loads, verify


@unittest.skipUnless(os.environ.get("W24_LIVE") == "1", "requires existing published W24 service views")
class PublishedServiceTests(unittest.TestCase):
    report: CaptureReport

    @classmethod
    def setUpClass(cls):
        cls.report = actual_inputs(cache=os.environ.get("W24_CACHE"))

    def test_observed_boundaries_and_byte(self):
        self.assertEqual(self.report["source"], "outer_run.Runtime")
        self.assertEqual(tuple(self.report["cases"]), CASES)
        for name, sides in self.report["cases"].items():
            verified = []
            for layout, obs in (("parent", sides["parent"]), ("child", sides["child"])):
                with self.subTest(case=name, layout=layout):
                    trace = obs["trace"]
                    check = verify(loads(json.dumps(trace)))
                    verified.append(check)
                    self.assertEqual(check.summary, obs["summary"])
                    self.assertEqual(obs["service"]["event_count"], 64)
                    events = trace["events"]
                    self.assertEqual(events[0]["kind"], "caller")
                    calls = [e for e in events if e["kind"] == "call"]
                    returns = {e["name"]: e for e in events if e["kind"] == "return"}
                    self.assertEqual([e["name"] for e in calls], ["outer", "pop", "forward", "publish"])
                    outer = calls[0]
                    self.assertEqual((outer["pc"], outer["transfer"]["pc"], outer["ra"]),
                                     (PUBLIC, events[0]["pc"] + 4, events[0]["pc"] + 8))
                    for call in calls:
                        ret = returns[call["name"]]
                        link = call["transfer"]["pc"] + call["transfer"]["size"]
                        self.assertEqual((call["ra"], ret["pc"], ret["ra"]), (link, link, link))
                        self.assertEqual(call["abi"], ret["abi"])
                    dispatches = [e for e in events if e["kind"] == "dispatch"]
                    self.assertEqual(tuple((e["transfer"]["pc"], e["pc"]) for e in dispatches),
                                     ROUTE if layout == "child" else ())
                    self.assertTrue(all(e["transfer"]["rd"] == 0 and e["ra"] == outer["ra"]
                                        for e in dispatches))
                    self.assertEqual([(e["address"], e["width"], e["value"]) for e in events
                                      if e["kind"] == "stack" and e["op"] == "w"],
                                     [(calls[2]["args"][4], 1, 0)])
                    self.assertEqual(returns["forward"]["band_after"], 0)
            with self.subTest(case=name):
                self.assertEqual(verified[0].logical, verified[1].logical)
                self.assertEqual((verified[0].summary["band_pointer"], verified[1].summary["band_pointer"]),
                                 (1178615227, 1178615243))
                self.assertNotEqual(verified[0].summary["trace_sha256"], verified[1].summary["trace_sha256"])

    def test_truncated_and_duplicated_observations_rejected(self):
        for name, sides in self.report["cases"].items():
            trace = deepcopy(sides["child"]["trace"])
            with self.subTest(case=name):
                self.assertEqual(trace["events"].pop()["kind"], "return")
                with self.assertRaisesRegex(TraceError, "truncated history"):
                    verify(trace)
                trace = deepcopy(sides["child"]["trace"])
                events = trace["events"]
                i = next(i for i, e in enumerate(events) if e["kind"] == "call" and e["name"] == "pop")
                events.insert(i, deepcopy(events[i]))
                for seq, event in enumerate(events):
                    event["seq"] = seq
                with self.assertRaisesRegex(TraceError, "idle outer body"):
                    verify(trace)


if __name__ == "__main__":
    unittest.main()
