"""Standard-library tests; all observations and pins here are synthetic."""

import copy
import hashlib
import itertools
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import w26_loader as w


# Spell out the oracle independently of the implementation's case table.
PLAN = (
    ("candidate", "child", "child", True),
    ("repeated", "child", "child", True),
    ("previous", "prior", "prior", True),
    ("mixed-code", "child", "raw", False),
    ("mixed-data", "raw", "child", False),
    ("parent-code-new-data", "prior", "child", False),
    ("new-code-parent-data", "child", "prior", False),
    ("corrupt-data-payload", "child", "broken", False),
)
ACCEPTED = ("candidate", "repeated", "previous")
MIXES = ("mixed-code", "mixed-data", "parent-code-new-data", "new-code-parent-data")
REFUSED = MIXES + ("corrupt-data-payload",)
OK = dict(result=0, requests=2, checked_pair=True, copies=2, io_reads=19,
          io_writes=14, module_pins=1, published=True, exposed=True, random_calls=1)
NO = dict(result=-22, requests=2, checked_pair=False, copies=0, io_reads=0,
          io_writes=0, module_pins=0, published=False, exposed=False, random_calls=0)


def encoded(doc):
    return json.dumps(doc, sort_keys=True).encode("utf-8")


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def put_photo(row, name, blob):
    row[name] = sha(blob)
    row.setdefault("lengths", {})[name] = len(blob)


def snapshots(code, data, runtime=None):
    bcode = b"\xa5" * len(code)
    bdata = b"\xa5" * len(data)
    return dict(input_code=code, input_data=data, before_code=bcode, before_data=bdata,
                copied=bcode if runtime is None else code,
                published_data=bdata if runtime is None else runtime)


class Fixture:
    def __init__(self):
        self.code = dict(child=b"synthetic child CODE", prior=b"prior CODE",
                         raw=b"raw comparison CODE!")
        # Distinct spans; child DATA crosses the file reader's block boundary.
        self.data = dict(child=b"C" * 65549, prior=b"P" * 25617, raw=b"R" * 25631)
        damaged = bytearray(self.data["child"])
        damaged[0x124] ^= 1
        self.data["broken"] = bytes(damaged)
        runtime = {g: b"init" + self.data[g][4:] for g in self.code}
        pins = {g: dict(code=sha(code), data=sha(self.data[g]), runtime_data=sha(runtime[g]))
                for g, code in self.code.items()}
        obs, src = sha(b"observer fixture"), sha(b"source fixture")
        old = dict(physical=False, production_selected=False,
                   build=dict(code=pins["prior"]["code"], data=pins["prior"]["data"],
                              parent=sha(b"W24 PAIR, not the W26 predecessor")),
                   loader=dict(binary=obs, kernel_source=src, production_selected=False,
                               rows=dict(candidate=dict(pins["prior"], **OK), parent=pins["raw"])))
        self.w25 = encoded(old)
        self.w25_pin = sha(self.w25)
        self.child = dict(
            physical=False, production_selected=False,
            build=dict(code=pins["child"]["code"], data=pins["child"]["data"],
                       parent=self.w25_pin, parent_code=pins["prior"]["code"],
                       parent_data=pins["prior"]["data"]),
            loader=dict(binary=obs, kernel_source=src, production_selected=False,
                        rows={"candidate": dict(pins["child"], **OK), "parent": pins["raw"],
                              "corrupt-data-payload": {"data": sha(self.data["broken"])}}),
        )
        self.receipt = dict(schema="w26-loader-v1", fixture="healthy-initialized-cpu-owned",
                            previous=self.w25_pin, observer=obs, source=src,
                            raw_data_descriptor_offset=25600, physical=False,
                            production_selected=False, device_io="mocked by checked Linux C harness",
                            cases={})
        self.repin_child()
        self.samples = {}
        for i, (case, cs, ds, ok) in enumerate(PLAN, 1):
            row = dict(run_id=f"synthetic-{i}", measurements=dict(OK if ok else NO))
            image = snapshots(self.code[cs], self.data[ds], runtime[ds] if ok else None)
            self.samples[case] = image
            for name, blob in image.items():
                put_photo(row, name, blob)
            self.receipt["cases"][case] = row

    def repin_child(self):
        # Re-anchor only these generated test documents, not actual evidence.
        self.w26 = encoded(self.child)
        self.w26_pin = sha(self.w26)
        self.receipt["pair"] = self.w26_pin

    def check(self, receipt=None, *, samples=None, loader_sha256=None):
        raw = encoded(self.receipt if receipt is None else receipt)
        return w.verify(self.w25, self.w26, raw, w25_sha256=self.w25_pin,
                        w26_sha256=self.w26_pin, snapshots=samples, loader_sha256=loader_sha256)


class LoaderTests(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()

    def test_photographed_digest_matrix(self):
        result = self.f.check(loader_sha256=sha(encoded(self.f.receipt)))
        self.assertEqual(result["accepted"], ACCEPTED)
        self.assertEqual(result["refused"], REFUSED)
        self.assertEqual(result["snapshots_checked"], ())
        self.assertEqual(len(result["digest_photos_only"]), 8 * 6)
        self.assertEqual(result["corruption_relation"], "trusted-pin-only")

    def test_complete_byte_snapshots_without_digest_photos(self):
        receipt = copy.deepcopy(self.f.receipt)
        samples = {}
        for name, row in receipt["cases"].items():
            for view in row.pop("lengths"):
                del row[view]
            samples[name] = dict(self.f.samples[name], row_json=encoded(row["measurements"]))
        result = self.f.check(receipt, samples=samples)
        self.assertEqual(result["accepted"], ACCEPTED)
        self.assertEqual(result["refused"], REFUSED)
        self.assertEqual(len(result["snapshots_checked"]), 8 * 6)
        self.assertEqual(result["digest_photos_only"], ())
        self.assertEqual(set(result["row_json_checked"]), set(samples))
        self.assertEqual(result["corruption_relation"], "snapshot-verified")
        self.assertIn("corrupt-data-payload", result["corruption_checked_from"])

    def test_required_preimages_lengths_measures_and_runs(self):
        for key in ("before_code", "before_data", "measurements", "run_id"):
            with self.subTest(missing=key):
                receipt = copy.deepcopy(self.f.receipt)
                row = receipt["cases"]["mixed-code"]
                del row[key]
                row["lengths"].pop(key, None)
                with self.assertRaises(w.CheckError):
                    self.f.check(receipt)
        receipt = copy.deepcopy(self.f.receipt)
        receipt["cases"]["repeated"]["run_id"] = receipt["cases"]["candidate"]["run_id"]
        with self.assertRaisesRegex(w.CheckError, "reused run_id"):
            self.f.check(receipt)
        receipt = copy.deepcopy(self.f.receipt)
        del receipt["cases"]["previous"]["lengths"]["published_data"]
        with self.assertRaisesRegex(w.CheckError, "need a length per digest"):
            self.f.check(receipt)
        del receipt["cases"]["previous"]
        with self.assertRaisesRegex(w.CheckError, "eight case labels"):
            self.f.check(receipt)

    def test_predecessor_is_not_frozen_comparator(self):
        row = self.f.receipt["cases"]["previous"]
        other = self.f.data["raw"]
        for k, value in snapshots(self.f.code["raw"], other, b"init" + other[4:]).items():
            put_photo(row, k, value)
        with self.assertRaisesRegex(w.CheckError, "previous input provenance"):
            self.f.check()

    def test_child_build_must_link_to_true_w25(self):
        self.f.child["build"]["parent_code"] = sha(self.f.code["raw"])
        self.f.repin_child()
        with self.assertRaisesRegex(w.CheckError, r"W26 build\.parent_code"):
            self.f.check()

    def test_property_only_identity_permutation_of_mixed_rows_is_accepted(self):
        # Same -22 counters, correctly paired before/after photos, and distinct
        # run IDs in every permutation. Only the required provenance can decide.
        original = self.f.receipt["cases"]
        for order in itertools.permutations(MIXES):
            with self.subTest(permutation=order):
                receipt = copy.deepcopy(self.f.receipt)
                for label, donor in zip(MIXES, order):
                    receipt["cases"][label] = dict(original[donor], run_id=original[label]["run_id"])
                if order == MIXES:
                    self.assertEqual(self.f.check(receipt)["refused"], REFUSED)
                else:
                    with self.assertRaisesRegex(w.CheckError, "input provenance"):
                        self.f.check(receipt)

    def test_property_refusal_rejects_writes_and_equal_non_prefills(self):
        for label in REFUSED:
            for before, after in (("before_code", "copied"), ("before_data", "published_data")):
                original = self.f.samples[label][after]
                for pos in {0, len(original) // 2, len(original) - 1}:
                    with self.subTest(case=label, view=after, offset=pos):
                        receipt = copy.deepcopy(self.f.receipt)
                        row = receipt["cases"][label]
                        edited = bytearray(original)
                        edited[pos] ^= 1
                        put_photo(row, after, edited)
                        with self.assertRaisesRegex(w.CheckError, "refused buffer changed"):
                            self.f.check(receipt)
                        put_photo(row, before, edited)
                        with self.assertRaisesRegex(w.CheckError, "0xa5 prefill"):
                            self.f.check(receipt)

    def test_refusals_cannot_hide_any_side_effect_counter(self):
        for key, bad in dict(result=0, requests=1, checked_pair=True, copies=1, io_reads=1,
                             io_writes=1, module_pins=1, random_calls=1, published=True,
                             exposed=True).items():
            with self.subTest(measure=key):
                receipt = copy.deepcopy(self.f.receipt)
                receipt["cases"]["corrupt-data-payload"]["measurements"][key] = bad
                with self.assertRaisesRegex(w.CheckError, "pre-copy refusal"):
                    self.f.check(receipt)
        self.f.receipt["cases"]["repeated"]["measurements"]["module_pins"] = True  # Not int 1.
        with self.assertRaisesRegex(w.CheckError, "acceptance.module_pins"):
            self.f.check()

    def test_accepted_runtime_is_neither_raw_nor_prefill_even_if_repinned(self):
        for role in ("input_data", "before_data"):
            with self.subTest(role=role):
                f = Fixture()
                for label in ("candidate", "repeated"):
                    bad = f.samples[label][role]
                    put_photo(f.receipt["cases"][label], "published_data", bad)
                f.child["loader"]["rows"]["candidate"]["runtime_data"] = sha(bad)
                f.repin_child()
                with self.assertRaisesRegex(w.CheckError, "raw DATA or still prefill"):
                    f.check()

    def test_snapshot_can_disprove_a_bad_corruption_pin(self):
        bad = bytearray(self.f.data["child"])
        bad[0x125] ^= 1  # Not the stipulated 0x124 flip; same length.
        label = "corrupt-data-payload"
        self.f.child["loader"]["rows"][label]["data"] = sha(bad)
        put_photo(self.f.receipt["cases"][label], "input_data", bad)
        self.f.repin_child()
        self.assertEqual(self.f.check()["corruption_relation"], "trusted-pin-only")
        with self.assertRaisesRegex(w.CheckError, "one-bit payload corruption"):
            self.f.check(samples={"candidate": {"input_data": self.f.data["child"]}})

    def test_snapshot_and_counter_sidecar_are_cross_checked(self):
        with self.assertRaisesRegex(w.CheckError, "snapshot vs digest photo"):
            self.f.check(samples={"previous": {"copied": self.f.code["raw"]}})
        with self.assertRaisesRegex(w.CheckError, r"row_json\.io_writes"):
            self.f.check(samples={"candidate": {"row_json": encoded(dict(OK, io_writes=0))}})

    def test_pins_and_unique_json_keys(self):
        with self.assertRaisesRegex(w.CheckError, "LOADER hash"):
            self.f.check(loader_sha256="a" * 64)
        duplicate = b'{"schema":"alternate",' + encoded(self.f.receipt)[1:]
        with self.assertRaisesRegex(w.CheckError, "duplicate JSON key"):
            w.verify(self.f.w25, self.f.w26, duplicate, w25_sha256=self.f.w25_pin,
                     w26_sha256=self.f.w26_pin)

    def test_actual_inputs_reads_explicit_paths(self):
        f = self.f
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            w25, w26, loader = (root / name for name in ("w25.json", "w26.json", "loader.json"))
            raw_receipt = encoded(f.receipt)
            for path, raw in ((w25, f.w25), (w26, f.w26), (loader, raw_receipt)):
                path.write_bytes(raw)
            sample = root / "synthetic-child-data"
            sample.write_bytes(f.data["child"])
            capture = {"repeated": {"input_data": sample}}
            with self.assertRaisesRegex(w.CheckError, "W25 PAIR hash"):
                w.actual_inputs(w25, w26, loader, w26_sha256=f.w26_pin)
            # Substitute only the synthetic test's historical pin, never a loader/helper.
            with patch.object(w, "W25_PAIR_SHA256", f.w25_pin):
                result = w.actual_inputs(w25, str(w26), loader, w26_sha256=f.w26_pin,
                                         snapshot_paths=capture, loader_sha256=sha(raw_receipt))
                self.assertEqual(result["corruption_checked_from"], ("repeated",))
                self.assertEqual(result["snapshots_checked"], (("repeated", "input_data"),))
                capture["repeated"]["input_data"] = root  # Directories are not snapshots.
                with self.assertRaisesRegex(w.CheckError, "expected a regular local file"):
                    w.actual_inputs(w25, w26, loader, w26_sha256=f.w26_pin, snapshot_paths=capture)


if __name__ == "__main__":
    unittest.main()
