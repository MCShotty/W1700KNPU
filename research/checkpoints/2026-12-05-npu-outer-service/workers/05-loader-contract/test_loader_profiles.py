"""Catalogue lineage checks and CLI/parser tests, without checkpoint file dependencies."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from loader_result import CheckError, decode_json, main, validate_policy, verify
from test_loader_result import fixture


# Independent expected values from the catalogue, not imported checker constants.
BAND = dict(
    code="58deefd74ad32a6773f271649ba55783431b2a318dd6fe264c464e0419706360",
    data="04f5b19f05e4681ed90f0dc77ab4fe615a24082541d74bbaff1b908f5a8b68e0",
    runtime_data="eb51e9fb15c8cd455bed824b305bbca950e288cc0470681bae9628a4464bf264",
)
FULL = dict(
    code="55b5e9ad759c7b4b0b8af32e8ff560b41c0726207d06614baf92d5c4c13500ac",
    data="b7306eda09ed97eeeeaa40b52bc6790bf682e5595d87e6c7521a85df2a467125",
    runtime_data="a8ef028d1b41ed7a722d2bc8eaf95f5646c0fccc38904dd60503c2d45cf1ed15",
)
REFERENCE = dict(
    code="3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
    data="0d34c8c8107473ef747e31d0eae508bd509bdab2d5fde77657f52ab79ceb17cf",
)
REFERENCE_RUNTIME = "63629ad618cbadad12e7a83d1d10be31574d211f0e370224a3057191c44ab0d6"
FULL_CORRUPT = "0a80051995a9c815b9b94931cd516a07c7d1b62db4d60698455b5e64ffa4d73e"


def anchored_policy():
    policy, _ = fixture()
    # Use placeholder candidate pins solely for testing policy validation. No
    # actual candidate or previous byte objects are being asserted here.
    policy.update(binary="eb9044d145371fdc39b5e1d04ae9044a5052d50441028453b2453f66ec832878",
                  kernel_source="44a71bbe0bbcc6cd5fbb2c412ef746f53a5475a95b8ab789060045ec425b6f66",
                  previous=FULL.copy(), reference=REFERENCE.copy())
    return policy


class ProfileTests(unittest.TestCase):
    def test_w24_pins_full_build_as_previous_and_legacy_as_reference(self):
        parsed = validate_policy(anchored_policy())
        self.assertEqual(parsed.previous.code, FULL["code"])
        self.assertEqual(parsed.previous.data, FULL["data"])
        self.assertEqual(parsed.previous.runtime_data, FULL["runtime_data"])
        self.assertEqual(parsed.reference.code, REFERENCE["code"])

    def test_not_loader_parent_or_build_parent_of_full(self):
        wrong_predecessors = (
            dict(REFERENCE, runtime_data=REFERENCE_RUNTIME), BAND,
            dict(FULL, runtime_data=BAND["runtime_data"]),
            dict(FULL, data=BAND["data"]),
        )
        for wrong in wrong_predecessors:
            with self.subTest(prior=wrong):
                document = anchored_policy()
                document["previous"] = wrong.copy()
                with self.assertRaisesRegex(CheckError, r"policy\.previous"):
                    validate_policy(document)

    def test_w24_candidate_must_not_reuse_historical_pins(self):
        for generation in (BAND, FULL):
            for key, digest in generation.items():
                with self.subTest(generation=generation["code"], field=key):
                    document = anchored_policy()
                    document["candidate"][key] = digest
                    with self.assertRaisesRegex(CheckError, rf"policy\.candidate\.{key}"):
                        validate_policy(document)
        document = anchored_policy()
        document["corrupt_data"] = FULL_CORRUPT
        with self.assertRaisesRegex(CheckError, r"policy\.corrupt_data"):
            validate_policy(document)

    def test_historical_profile_has_distinct_anchored_roles(self):
        document = anchored_policy()
        document.update(previous=BAND.copy(), candidate=FULL.copy(), corrupt_data=FULL_CORRUPT)
        parsed = validate_policy(document, profile="w23-full")
        self.assertEqual(parsed.previous.runtime_data, BAND["runtime_data"])
        self.assertEqual(parsed.candidate.runtime_data, FULL["runtime_data"])
        document["candidate"]["runtime_data"] = BAND["runtime_data"]
        with self.assertRaisesRegex(CheckError, r"policy\.candidate"):
            validate_policy(document, profile="w23-full")

    def test_historical_observer_pins_are_not_overridable_in_w24(self):
        for key in ("binary", "kernel_source"):
            with self.subTest(field=key):
                document = anchored_policy()
                document[key] = "0" * 64
                with self.assertRaisesRegex(CheckError, rf"policy\.{key}"):
                    validate_policy(document)

    def test_synthetic_profile_requires_explicit_selection(self):
        with self.assertRaisesRegex(CheckError, r"policy\.binary"):
            verify(*fixture())


class JsonTests(unittest.TestCase):
    def test_duplicate_json_members_not_last_key_wins(self):
        with self.assertRaisesRegex(CheckError, "duplicate key"):
            decode_json('{"rows":{"candidate":{"copies":1,"copies":0}}}')

    def test_bad_json_rejected(self):
        for text in ('{"x": NaN}', '{"x": Infinity}', '{"x": }'):
            with self.subTest(text=text):
                with self.assertRaises(CheckError):
                    decode_json(text)

    def test_cli_report_and_nonzero_on_rejection(self):
        policy, evidence = fixture()
        with TemporaryDirectory() as folder:
            p = Path(folder) / "policy.json"
            e = Path(folder) / "capture.json"
            p.write_text(json.dumps(policy), encoding="utf-8")
            e.write_text(json.dumps(evidence), encoding="utf-8")
            argv = ["--profile", "synthetic", str(p), str(e)]
            output = StringIO()
            with redirect_stdout(output):
                self.assertEqual(main(argv), 0)
            report = json.loads(output.getvalue())
            self.assertEqual(report["accepted"], ["candidate", "previous", "repeated"])
            self.assertEqual(len(report["refused_without_side_effects"]), 5)
            evidence["loader"]["rows"]["parent-code-new-data"]["io_writes"] = 1
            e.write_text(json.dumps(evidence), encoding="utf-8")
            error = StringIO()
            with redirect_stderr(error):
                self.assertEqual(main(argv), 1)
            self.assertIn("parent-code-new-data.io_writes", error.getvalue())


if __name__ == "__main__":
    unittest.main()
