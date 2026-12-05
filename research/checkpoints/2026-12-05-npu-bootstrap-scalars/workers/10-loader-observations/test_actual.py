"""Required measured-input test and metadata-only negative controls."""

import copy
import json
import unittest

import actual
import loader


def _report(filename):
    return loader._json(loader._env("W30_HERE") / filename)[0]


def _code(env):
    return loader._read(loader._env(env), loader.CODE_LEN, exact=True)


class ActualTests(unittest.TestCase):
    def test_actual_captures(self):
        result = actual.check()
        self.assertEqual(json.loads(json.dumps(result, allow_nan=False)), result)
        expected = dict(cases=8, binary_files=48, counter_files=8, external_code_files=3,
                        accepted=3, refused=5, repeat_equal=True)
        self.assertEqual({key: result[key] for key in expected}, expected)
        self.assertIs(result["shared_repeat_equal"], True)
        self.assertIs(result["raw_and_initialized_data_distinct"], True)
        drift = result["code_drift"]
        self.assertEqual(drift["w30_vs_w29"], 225)
        self.assertGreater(drift["w30_vs_shipping"], 0)
        self.assertGreater(drift["w29_vs_shipping"], 0)

    def test_report_cannot_label_raw_repeat_data_as_initialized(self):
        report = copy.deepcopy(_report("LOADER.json"))
        obs = _report("LOADER_OBS.json")
        row = report["cases"]["repeated"]
        row["published_data"] = row["input_data"]
        with self.assertRaisesRegex(loader.EvidenceError, r"LOADER\.json\.cases\.repeated"):
            actual._check_loader_report(report, obs)

    def test_report_cannot_claim_changed_refusal_destinations(self):
        report = _report("LOADER.json")
        obs = _report("LOADER_OBS.json")
        for case, (code_role, data_role) in loader.CASES.items():
            if code_role == data_role:
                continue
            for key in ("copied", "published_data"):
                with self.subTest(case=case, destination=key):
                    changed = copy.deepcopy(report)
                    changed["cases"][case][key] = report["cases"]["candidate"][key]
                    with self.assertRaisesRegex(loader.EvidenceError, rf"LOADER\.json\.cases\.{case}"):
                        actual._check_loader_report(changed, obs)

    def test_repeat_cannot_use_the_previous_run_digest(self):
        cases = _report("LOADER_OBS.json")["cases"]
        row = dict(cases["repeated"], copied=cases["previous"]["copied"])
        with self.assertRaisesRegex(loader.EvidenceError, "shared repeat capture digest"):
            actual._check_shared_repeat(_code("W30_CHILD_CODE"), row)

    def test_pair_cannot_underreport_code_drift(self):
        build = copy.deepcopy(_report("PAIR.json")["build"])
        build["different_code_bytes"] -= 1
        with self.assertRaisesRegex(loader.EvidenceError, "PAIR.build.different_code_bytes"):
            actual._check_code_delta(build, _code("W30_CHILD_CODE"), _code("W30_PARENT_CODE"))


if __name__ == "__main__":
    unittest.main()
