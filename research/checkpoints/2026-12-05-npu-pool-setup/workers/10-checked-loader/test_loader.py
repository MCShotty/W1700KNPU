"""Standard-library tests using ordinary synthetic bytes, never firmware."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import loader


NAMES = (
    ("candidate", "W28", "W28", True),
    ("corrupt-data-payload", "W28", "damaged", False),
    ("mixed-code", "W28", "stock", False),
    ("mixed-data", "stock", "W28", False),
    ("new-code-parent-data", "W28", "W27", False),
    ("parent-code-new-data", "W27", "W28", False),
    ("previous", "W27", "W27", True),
    ("repeated", "W28", "W28", True),
)
FILES = dict(input_code="CODE.bin", input_data="DATA.bin", before_code="CODE-before.bin",
             before_data="DATA-before.bin", copied="CODE-copied.bin", published_data="DATA-published.bin")
CODE = {role: bytes([i]) * 1099244 for i, role in enumerate(("W28", "W27", "stock"), 1)}


def data(fill, word):
    return fill * 16 + word.to_bytes(4, "little") + fill * (25728 - 20)


RAW = dict(W28=data(b"a", 0x240), W27=data(b"b", 0x250), stock=data(b"c", 0x260))
INIT = dict(W28=data(b"d", 0x290), W27=data(b"e", 0x2A0), stock=data(b"f", 0x2B0))
BEFORE = (b"C" * 1099244, b"D" * 25728)
COUNTS = {
    True: dict(checked_pair=True, copies=2, exposed=True, io_reads=19, io_writes=14,
               module_pins=1, published=True, random_calls=1, requests=2, result=0),
    False: dict(checked_pair=False, copies=0, exposed=False, io_reads=0, io_writes=0,
                module_pins=0, published=False, random_calls=0, requests=2, result=-22),
}
SCOPE = dict(physical=False, production_selected=False)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def put_json(path, obj):
    raw = (json.dumps(obj, sort_keys=True) + "\n").encode()
    path.write_bytes(raw)
    return sha(raw)


def pair_inputs(role):
    return dict(code=sha(CODE[role]), data=sha(RAW[role]))


def matched(role):
    return dict(COUNTS[True], **pair_inputs(role), copied=sha(CODE[role]), runtime_data=sha(INIT[role]))


class LoaderTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.capture, self.w28, self.w27 = (self.root / name for name in ("captures", "w28", "w27"))
        for folder in (self.capture, self.w28, self.w27):
            folder.mkdir()

    def fixture(self, *, damage=(37, 4), replace=None):
        # Replacement precedes measurement: tests can isolate byte/role checks
        # even when all the synthetic receipts agree with the substituted bytes.
        stock = matched("stock")
        source, binary = "a" * 64, "b" * 64
        parent = dict(SCOPE, build=pair_inputs("W27"), loader=dict(
            binary="c" * 64, kernel_source=source, production_selected=False,
            rows=dict(parent=stock, candidate=matched("W27"))))
        self.parent_pin = put_json(self.w27 / "PAIR.json", parent)
        data_bad = bytearray(RAW["W28"])
        offset, mask = damage
        data_bad[offset] ^= mask
        raw = dict(RAW, damaged=bytes(data_bad))
        evidence, pair_rows, mixes = {}, {"parent": stock}, {}
        for index, (name, code_role, data_role, allow) in enumerate(NAMES, 1):
            folder = self.capture / name
            folder.mkdir(exist_ok=True)
            after = (CODE[code_role], INIT[data_role]) if allow else BEFORE
            snap = dict(zip(FILES, (CODE[code_role], raw[data_role], *BEFORE, *after)))
            if replace and replace[0] == name:
                snap[replace[1]] = replace[2]
            for key, filename in FILES.items():
                (folder / filename).write_bytes(snap[key])
            counts = COUNTS[allow]
            put_json(folder / "row.json", counts)
            h = {k: sha(v) for k, v in snap.items()}
            evidence[name] = dict(h, lengths={k: len(v) for k, v in snap.items()},
                                  measurements=counts, run_id=f"synthetic-{index}")
            if name in ("new-code-parent-data", "parent-code-new-data"):
                mixes[name] = counts
            elif name != "previous":
                pair_rows[name] = dict(counts, code=h["input_code"], data=h["input_data"],
                                       copied=h["copied"], runtime_data=h["published_data"])
        build = dict(pair_inputs("W28"), parent=self.parent_pin,
                     parent_code=sha(CODE["W27"]), parent_data=sha(RAW["W27"]))
        pair_pin = put_json(self.w28 / "PAIR.json", dict(SCOPE, build=build, mixed=mixes,
            loader=dict(binary=binary, kernel_source=source, production_selected=False, rows=pair_rows)))
        self.obs_path = self.w28 / "LOADER_OBS.json"
        self.obs_pin = put_json(self.obs_path, dict(SCOPE, schema="synthetic-w28-loader",
            fixture="healthy-initialized-cpu-owned", device_io="mocked by checked Linux C harness",
            raw_data_descriptor_offset=0x6400, pair=pair_pin, previous=self.parent_pin,
            observer=binary, source=source, cases=evidence))

    def audit(self, **kwargs):
        # The production entry point never accepts a caller-selected W27 pin.
        with patch.object(loader, "W27_PAIR_PIN", self.parent_pin):
            return loader.verify(self.capture, self.w28, self.w27, **kwargs)

    def pointer_plan(self, **overrides):
        raw = dict(case="candidate", image="input_data", offset=16, base=0x200, target_offset=0x40)
        published = dict(raw, image="published_data", target_offset=0x90)
        published.update(overrides)
        path = self.root / "words.json"
        put_json(path, {"checks": [raw, published]})
        return path

    def test_byte_backed_matrix_and_pointer_offsets(self):
        self.fixture()
        child = self.capture / "candidate" / "CODE.bin"
        report = self.audit(child_code=child, pointers=self.pointer_plan(), obs_sha256=self.obs_pin)
        self.assertEqual((report["capture_files_checked"], report["sidecars_checked"]), (48, 8))
        self.assertEqual((report["accepted"], report["rejected"]), (3, 5))
        self.assertTrue(report["candidate_repeated_identical"])
        self.assertEqual(report["raw_data_descriptor_offset"], 0x6400)
        self.assertEqual(report["one_bit_damage"], dict(bits=1, byte_offset=37, xor_mask=4,
                                                        descriptor_unchanged=True))
        for name, code, raw, accepted in NAMES:
            case = report["cases"][name]
            self.assertEqual((case["code_cohort"], case["raw_data_cohort"]),
                             (code, "damaged-W28" if raw == "damaged" else raw))
            self.assertEqual(case["measurements"], COUNTS[accepted])
            self.assertEqual((case["code_unchanged"], case["data_unchanged"]), (not accepted,) * 2)
        pointers = report["pointer_offsets"]
        self.assertEqual(pointers["status"], "verified-supplied-words")
        self.assertEqual([p["target_offset"] for p in pointers["checks"]], [0x40, 0x90])
        self.assertEqual(self.audit()["pointer_offsets"]["status"], "not-checked")

    def test_sidecar_is_exactly_ten_typed_counters(self):
        self.fixture()
        path = self.capture / "candidate" / "row.json"
        for extras in (dict(run_id="invented"), dict(checked_pair=1), dict(io_reads=19.0), COUNTS[False]):
            with self.subTest(extras=extras):
                put_json(path, dict(COUNTS[True], **extras))
                with self.assertRaisesRegex(loader.EvidenceError, "row.json ten counters"):
                    self.audit()
        path.write_text('{"result": 0, "result": 0}')
        with self.assertRaisesRegex(loader.EvidenceError, "duplicate JSON key"):
            self.audit()

    def test_no_receipt_substitution_or_partial_file(self):
        self.fixture()
        path = self.capture / "previous" / "DATA-published.bin"
        path.unlink()
        with self.assertRaisesRegex(loader.EvidenceError, "required regular file missing"):
            self.audit()
        path.write_bytes(INIT["W27"] + b"\0")
        with self.assertRaisesRegex(loader.EvidenceError, "expected 25728 bytes"):
            self.audit()
        path.write_bytes(RAW["W27"])
        with self.assertRaisesRegex(loader.EvidenceError, "capture SHA-256"):
            self.audit()

    def test_stock_and_direct_parent_are_not_interchangeable(self):
        for name, key, replacement, message in (
            ("new-code-parent-data", "input_data", RAW["stock"], "W27 data cohort"),
            ("mixed-data", "input_code", CODE["W27"], "stock code cohort"),
        ):
            with self.subTest(name=name):
                self.fixture(replace=(name, key, replacement))
                with self.assertRaisesRegex(loader.EvidenceError, message):
                    self.audit()

    def test_destination_and_repeat_invariants_even_if_remeasured(self):
        for name, key, replacement, message in (
            ("mixed-code", "published_data", INIT["W28"], "rejection changed a destination"),
            ("candidate", "copied", BEFORE[0], "incorrect CODE copy"),
            ("candidate", "published_data", RAW["W28"], "missing initialized DATA"),
            ("repeated", "published_data", INIT["W27"], "candidate/repeated capture bytes differ"),
        ):
            with self.subTest(name=name, key=key):
                self.fixture(replace=(name, key, replacement))
                with self.assertRaisesRegex(loader.EvidenceError, message):
                    self.audit()

    def test_damage_must_be_one_bit_and_before_descriptor(self):
        for damage, message in (((37, 3), "exactly one bit"), ((0x6400, 4), "outside the raw DATA payload")):
            with self.subTest(damage=damage):
                self.fixture(damage=damage)
                with self.assertRaisesRegex(loader.EvidenceError, message):
                    self.audit()

    def test_pointer_expectations_are_checked_against_bytes(self):
        self.fixture()
        for overrides, message in ((dict(target_offset=0x40), "target offset mismatch"),
                                   (dict(offset=17), "out-of-range/unaligned"),
                                   (dict(offset=25728), "out-of-range/unaligned")):
            with self.subTest(overrides=overrides):
                with self.assertRaisesRegex(loader.EvidenceError, message):
                    self.audit(pointers=self.pointer_plan(**overrides))

    def test_parent_receipt_pin_and_explicit_code_file(self):
        self.fixture()
        with self.assertRaisesRegex(loader.EvidenceError, "W27 PAIR raw pin"):
            loader.verify(self.capture, self.w28, self.w27)
        with self.assertRaisesRegex(loader.EvidenceError, "W27: supplied CODE differs"):
            self.audit(parent_code=self.capture / "candidate" / "CODE.bin")

    def test_observation_needs_distinct_runs(self):
        self.fixture()
        obs = json.loads(self.obs_path.read_bytes())
        obs["cases"]["previous"]["run_id"] = obs["cases"]["candidate"]["run_id"]
        put_json(self.obs_path, obs)
        with self.assertRaisesRegex(loader.EvidenceError, "duplicate run ID"):
            self.audit()


if __name__ == "__main__":
    unittest.main()
