"""Run with `python -m unittest -v test_loader` under the assigned W30 env.

The positive integration test requires the actual local files (no skips or
substitutes). Negative controls change metadata copies or a path setting only;
no capture binary is edited or produced and no loader transaction is issued.
"""

import copy
import hashlib
import json
import os
from pathlib import Path
import re
import unittest
from unittest.mock import patch

import loader


def _encode(document):
    return json.dumps(document, sort_keys=True, allow_nan=False).encode("utf-8")


class MeasurementTests(unittest.TestCase):
    def test_exact_boolean_and_integer_profiles(self):
        ok = dict(checked_pair=True, copies=2, exposed=True, io_reads=19,
                  io_writes=14, module_pins=1, published=True, random_calls=1,
                  requests=2, result=0)
        refused = dict(checked_pair=False, copies=0, exposed=False, io_reads=0,
                       io_writes=0, module_pins=0, published=False, random_calls=0,
                       requests=2, result=-22)
        for accept, expected in ((True, ok), (False, refused)):
            loader._check_counters(expected, accept, "unit counters")
            for field, value in expected.items():
                if type(value) is bool:
                    alternatives = (int(value), not value)
                else:
                    alternatives = (float(value), value + 1)
                for wrong in alternatives:
                    with self.subTest(accept=accept, field=field, wrong=wrong):
                        with self.assertRaises(loader.EvidenceError):
                            loader._check_counters(dict(expected, **{field: wrong}),
                                                   accept, "unit counters")
            missing = dict(expected)
            del missing["requests"]
            for wrong in (missing, dict(expected, run_id="not part of row.json")):
                with self.assertRaises(loader.EvidenceError):
                    loader._check_counters(wrong, accept, "unit counters")

    def test_ambiguous_json_is_rejected(self):
        for raw, message in ((b'{"requests":2,"requests":2}', "duplicate JSON key"),
                             (b'{"result":NaN}', "non-JSON number")):
            with self.subTest(raw=raw), patch.object(loader, "_read", return_value=raw):
                with self.assertRaisesRegex(loader.EvidenceError, message):
                    loader._json(Path("row.json"))


class AssignedCaptureTests(unittest.TestCase):
    @staticmethod
    def _observations():
        path = Path(os.environ["W30_HERE"]) / "LOADER_OBS.json"
        return path, loader._json(path)[0]

    def _reject_metadata(self, replacements, message):
        # The normal audit still gets all other bytes from the assigned files.
        read = loader._read

        def read_with_metadata_copy(path, limit, *, exact=False):
            if path in replacements:
                self.assertEqual(path.suffix, ".json")
                self.assertFalse(exact)
                return replacements[path]
            return read(path, limit, exact=exact)

        with patch.object(loader, "_read", side_effect=read_with_metadata_copy):
            with self.assertRaisesRegex(loader.EvidenceError, re.escape(message)):
                loader.check()

    def _reject_pair_edit(self, edit, message):
        pair_path = Path(os.environ["W30_HERE"]) / "PAIR.json"
        pair, _ = loader._json(pair_path)
        edit(pair)
        raw = _encode(pair)
        obs_path, obs = self._observations()
        # Rebind only the copied report so the intended semantic check, not
        # just the outer file-digest check, must reject this edit.
        obs["pair"] = hashlib.sha256(raw).hexdigest()
        self._reject_metadata({pair_path: raw, obs_path: _encode(obs)}, message)

    def test_check_assigned_evidence(self):
        expected = dict(cases=8, binary_files=48, counter_files=8, external_code_files=3,
                        accepted=3, refused=5, repeat_equal=True)
        self.assertEqual(_encode(loader.check()), _encode(expected))

    def test_hash_claims_cannot_replace_any_snapshot_column(self):
        path, obs = self._observations()
        for field, filename in (("input_code", "CODE.bin"),
                                ("input_data", "DATA.bin"),
                                ("before_code", "CODE-before.bin"),
                                ("before_data", "DATA-before.bin"),
                                ("copied", "CODE-copied.bin"),
                                ("published_data", "DATA-published.bin")):
            with self.subTest(field=field):
                changed = copy.deepcopy(obs)
                row = changed["cases"]["candidate"]
                original = row[field]
                row[field] = ("1" if original[0] == "0" else "0") + original[1:]
                self._reject_metadata({path: _encode(changed)}, f"candidate/{filename} capture SHA-256")

    def test_capture_measurement_and_observation_types(self):
        row_path = Path(os.environ["W30_CAPTURE"]) / "mixed-code" / "row.json"
        measured, _ = loader._json(row_path)
        measured["copies"] = False  # Python considers this equal to the recorded 0.
        self._reject_metadata({row_path: _encode(measured)}, "mixed-code/row.json counters")
        path, obs = self._observations()
        lengths = obs["cases"]["candidate"]["lengths"]
        lengths["before_data"] = float(lengths["before_data"])
        self._reject_metadata({path: _encode(obs)}, "candidate capture lengths")

    def test_observation_scope_and_generation_links(self):
        path, obs = self._observations()
        for field, value in (("schema", "w29-loader-v1"), ("pair", obs["previous"]),
                             ("previous", obs["pair"]), ("physical", 0),
                             ("production_selected", True)):
            with self.subTest(field=field):
                self._reject_metadata({path: _encode(dict(obs, **{field: value}))}, f"LOADER_OBS.{field}")

    def test_w29_is_pinned_as_raw_json(self):
        path = Path(os.environ["W29_HERE"]) / "PAIR.json"
        raw = loader._read(path, loader.JSON_LIMIT)
        self._reject_metadata({path: raw + b"\n"}, "PAIR.json raw SHA-256")

    def test_direct_parent_is_not_shipping(self):
        def edit(pair):
            pair["build"]["parent_code"] = pair["loader"]["rows"]["parent"]["code"]

        self._reject_pair_edit(edit, "W30 direct W29 parent links")
        with patch.dict(os.environ, {"W30_PARENT_CODE": os.environ["W30_SHIPPING_CODE"]}):
            with self.assertRaisesRegex(loader.EvidenceError, "W30_PARENT_CODE direct SHA-256"):
                loader.check()

    def test_pair_cannot_label_raw_data_as_published(self):
        def edit(pair):
            row = pair["loader"]["rows"]["candidate"]
            row["runtime_data"] = row["data"]

        self._reject_pair_edit(edit, "candidate PAIR row")

    def test_repeat_requires_different_run_id(self):
        path, obs = self._observations()
        cases = obs["cases"]
        cases["repeated"]["run_id"] = cases["candidate"]["run_id"]
        self._reject_metadata({path: _encode(obs)}, "repeated: missing or duplicate run ID")


if __name__ == "__main__":
    unittest.main()
