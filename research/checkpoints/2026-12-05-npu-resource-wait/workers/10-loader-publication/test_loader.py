"""Unit controls on inert metadata only; never build or replay loader inputs."""

import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

import loader


# Documented W30 refusal counter projection, not a captured W31 row.
REFUSAL = dict(checked_pair=False, copies=0, exposed=False, io_reads=0,
               io_writes=0, module_pins=0, published=False, random_calls=0,
               requests=2, result=-22)


def labels():
    """Inert stand-ins for digest labels, with no corresponding buffers."""
    return {key: digit * 64 for key, digit in zip(loader.FILES, "abcdef")}


def declaration(run="inert"):
    return dict(labels(), run_id=run, measurements=REFUSAL.copy(),
                lengths={key: size for key, (_, size) in loader.FILES.items()})


class LoaderMetadataTests(unittest.TestCase):
    def test_native_fingerprint_is_typed_and_independent_of_field_order(self):
        encoded = (b'{"checked_pair":false,"copies":0,"exposed":false,"io_reads":0,'
                   b'"io_writes":0,"module_pins":0,"published":false,"random_calls":0,'
                   b'"requests":2,"result":-22}')
        self.assertEqual(loader._fingerprint(dict(reversed(list(REFUSAL.items())))),
                         hashlib.sha256(encoded).hexdigest())
        for key, value in (("checked_pair", 0), ("copies", False), ("requests", 2.0)):
            with self.subTest(key=key), self.assertRaisesRegex(loader.EvidenceError, "type"):
                loader._fingerprint(dict(REFUSAL, **{key: value}))

    def test_native_fingerprint_changes_with_any_counter(self):
        original = loader._fingerprint(REFUSAL)
        for key, value in REFUSAL.items():
            changed = not value if type(value) is bool else value + 1
            with self.subTest(key=key):
                self.assertNotEqual(original, loader._fingerprint(dict(REFUSAL, **{key: changed})))

    def test_same_refusal_for_both_mixes_does_not_establish_unchanged_buffers(self):
        receipt = SimpleNamespace(label="inert", mixed={case: REFUSAL.copy() for case in loader.GENERATION_MIXES})
        for case in ("new-code-parent-data", "parent-code-new-data"):
            loader._pair_case(receipt, case, {}, REFUSAL)
            loader._check_effects(case, accepted=False, effects=dict(code_unchanged=True, data_unchanged=True))
            for buffer in ("code", "data"):
                facts = dict(code_unchanged=True, data_unchanged=True)
                facts[f"{buffer}_unchanged"] = False
                with self.subTest(case=case, buffer=buffer), self.assertRaisesRegex(
                        loader.EvidenceError, f"refusal changed {buffer.upper()}"):
                    loader._check_effects(case, accepted=False, effects=facts)

    def test_acceptance_keeps_raw_and_published_data_distinct(self):
        hashes = labels()
        projected = loader._projection(hashes, loader.W30_ACCEPT)
        self.assertEqual(projected["data"], hashes["input_data"])
        self.assertEqual(projected["runtime_data"], hashes["published_data"])
        self.assertNotEqual(projected["data"], projected["runtime_data"])
        facts = dict(code_equals_input=True, code_unchanged=False,
                     data_unchanged=False, published_equals_raw=False)
        loader._check_effects("candidate", accepted=True, effects=facts)
        for key in ("data_unchanged", "published_equals_raw"):
            with self.subTest(key=key), self.assertRaisesRegex(loader.EvidenceError, "DATA output"):
                loader._check_effects("candidate", accepted=True, effects=dict(facts, **{key: True}))

    def test_previous_checks_w30_candidate_not_shipping(self):
        hashes = labels()
        row = loader._projection(hashes, loader.W30_ACCEPT)
        shipping = dict(row, code="0" * 64)
        old = SimpleNamespace(label="W30", rows={"candidate": row, "parent": shipping})
        new = SimpleNamespace(label="W31", rows={"parent": shipping})
        loader._pair_case(new, "previous", hashes, loader.W30_ACCEPT, parent=old)
        with self.assertRaisesRegex(loader.EvidenceError, "candidate vs W31 previous"):
            loader._pair_case(new, "previous", dict(hashes, input_code=shipping["code"]),
                              loader.W30_ACCEPT, parent=old)

    def test_shipping_requires_both_counter_rows_and_rejects_drift(self):
        # Only the input *labels* come from the shipping anchor. The values
        # used in this unit control are not asserted to be shipping counters.
        inert = dict(REFUSAL, **loader.SHIPPING)
        measured = loader._shipping(inert.copy(), inert)
        self.assertEqual(measured["W31"], measured["W30"])
        with self.assertRaisesRegex(loader.EvidenceError, "shipping counter continuity"):
            loader._shipping(dict(inert, io_writes=1), inert)
        missing = inert.copy()
        del missing["io_writes"]
        with self.assertRaisesRegex(loader.EvidenceError, "W31 shipping: missing"):
            loader._shipping(missing, inert)

    def test_all_case_declarations_and_distinct_repeat_run_are_required(self):
        rows = {case: declaration(case) for case in loader.CASES}
        loader._cases(rows, "inert cases")
        with self.assertRaisesRegex(loader.EvidenceError, "duplicate run ID"):
            loader._cases(dict(rows, repeated=declaration("candidate")), "inert cases")
        del rows["repeated"]
        with self.assertRaisesRegex(loader.EvidenceError, "missing fields"):
            loader._cases(rows, "inert cases")

    def test_hash_and_length_declarations_cannot_replace_missing_snapshot(self):
        with TemporaryDirectory() as root, self.assertRaisesRegex(
                loader.EvidenceError, "candidate/CODE.bin: required regular file missing"):
            loader._snapshots(Path(root), "candidate", declaration())

    def test_missing_public_receipt_is_not_success(self):
        with TemporaryDirectory() as root, self.assertRaisesRegex(
                loader.EvidenceError, "W31 PAIR.json: required regular file missing"):
            loader._public(Path(root), "W31")

    def test_ambiguous_native_json_is_rejected(self):
        with TemporaryDirectory() as root:
            metadata = Path(root) / "row.json"
            for value, message in (("{\"requests\":2,\"requests\":0}", "duplicate JSON key"),
                                   ("{\"requests\":NaN}", "non-JSON number")):
                metadata.write_text(value, encoding="utf-8")
                with self.subTest(message=message), self.assertRaisesRegex(loader.EvidenceError, message):
                    loader._json(metadata, "inert metadata")


if __name__ == "__main__":
    unittest.main()
