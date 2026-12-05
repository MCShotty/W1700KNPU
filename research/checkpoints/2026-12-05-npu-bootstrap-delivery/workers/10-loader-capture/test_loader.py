"""Isolated, full-size synthetic captures for the W29 evidence verifier."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import loader


CODE_N, DATA_N, DESCRIPTOR = 1099244, 25728, 25600
FILE = {
    "input_code": "CODE.bin", "input_data": "DATA.bin",
    "before_code": "CODE-before.bin", "before_data": "DATA-before.bin",
    "copied": "CODE-copied.bin", "published_data": "DATA-published.bin",
}
ROLES = {
    "candidate": ("W29", "W29"),
    "corrupt-data-payload": ("W29", "damaged-W29"),
    "mixed-code": ("W29", "stock"),
    "mixed-data": ("stock", "W29"),
    "new-code-parent-data": ("W29", "W28"),
    "parent-code-new-data": ("W28", "W29"),
    "previous": ("W28", "W28"),
    "repeated": ("W29", "W29"),
}
DIRECT = {"new-code-parent-data", "parent-code-new-data"}
ACCEPTS = {"candidate", "repeated", "previous"}
OK = dict(checked_pair=True, copies=2, exposed=True, io_reads=19, io_writes=14,
          module_pins=1, published=True, random_calls=1, requests=2, result=0)
NO = dict(checked_pair=False, copies=0, exposed=False, io_reads=0, io_writes=0,
          module_pins=0, published=False, random_calls=0, requests=2, result=-22)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write_json(path, obj):
    path.write_text(json.dumps(obj, sort_keys=True) + "\n", encoding="utf-8")


def flip(data, offset, mask):
    return data[:offset] + bytes([data[offset] ^ mask]) + data[offset + 1:]


def put_word(data, offset, word):
    return data[:offset] + word.to_bytes(4, "little") + data[offset + 4:]


def projection(counts, code, data, copied, initialized):
    return dict(counts, code=sha(code), data=sha(data), copied=sha(copied),
                runtime_data=sha(initialized))


class LoaderAuditTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.capture, self.here, self.parent_here = (self.root / n for n in ("capture", "W29", "W28"))
        for p in (self.capture, self.here, self.parent_here):
            p.mkdir()
        self.obs_path = self.here / "LOADER_OBS.json"
        self.parent_path = self.parent_here / "PAIR.json"
        self.code = dict(W29=b"\x29" * CODE_N, W28=b"\x28" * CODE_N, stock=b"\x20" * CODE_N)
        self.raw = dict(W29=b"\x61" * DATA_N, W28=b"\x62" * DATA_N, stock=b"\x63" * DATA_N)
        self.raw["damaged-W29"] = flip(self.raw["W29"], 73, 8)
        self.runtime = {role: put_word(self.raw[role], 32, word) for role, word in
                        (("W29", 0x11223344), ("W28", 0x55667788), ("stock", 0x12345678))}
        self.before_code, self.before_data = b"\xe3" * CODE_N, b"\xe4" * DATA_N
        scope = dict(physical=False, production_selected=False)
        source = sha(b"fixture Linux source")
        observer = sha(b"fixture W29 observer")
        old_build = dict(code=sha(self.code["W28"]), data=sha(self.raw["W28"]))
        old_rows = {row: projection(OK, self.code[role], self.raw[role], self.code[role], self.runtime[role])
                    for row, role in (("candidate", "W28"), ("parent", "stock"))}
        self.old = dict(scope, build=old_build,
                        loader=dict(binary=sha(b"fixture W28 observer"), kernel_source=source,
                                    production_selected=False, rows=old_rows))
        write_json(self.parent_path, self.old)
        parent_pin = sha(self.parent_path.read_bytes())
        # Only this test process substitutes synthetic parent pins. The public
        # verifier and CLI do not accept replacement pins for W28.
        pins = patch.multiple(loader, W28_PAIR_PIN=parent_pin, W28_CODE_PIN=old_build["code"])
        pins.start()
        self.addCleanup(pins.stop)
        self.pair = dict(scope, build=dict(code=sha(self.code["W29"]), data=sha(self.raw["W29"]),
                                         parent=parent_pin, parent_code=old_build["code"],
                                         parent_data=old_build["data"]), mixed={},
                         loader=dict(binary=observer, kernel_source=source, production_selected=False,
                                     rows={"parent": old_rows["parent"].copy()}))
        self.obs = dict(scope, cases={}, previous=parent_pin, fixture="healthy-initialized-cpu-owned",
                        device_io="mocked by checked Linux C harness", schema="synthetic-loader-v1",
                        observer=observer, source=source, raw_data_descriptor_offset=DESCRIPTOR)
        self.snap = {}
        for name, (code_role, data_role) in ROLES.items():
            accepted = name in ACCEPTS
            code = self.code[code_role]
            self.snap[name] = dict(input_code=code, input_data=self.raw[data_role],
                                   before_code=self.before_code, before_data=self.before_data,
                                   copied=code if accepted else self.before_code,
                                   published_data=self.runtime[data_role] if accepted else self.before_data)
            self.record(name)
        self.bind()

    def record(self, name, **replacement):
        """Rewrite a case and its observation/projection, preserving the fixed counters."""
        snap = self.snap[name]
        snap.update(replacement)
        directory = self.capture / name
        directory.mkdir(exist_ok=True)
        for key, data in snap.items():
            (directory / FILE[key]).write_bytes(data)
        counts = OK if name in ACCEPTS else NO
        write_json(directory / "row.json", counts)
        entry = {k: sha(v) for k, v in snap.items()}
        self.obs["cases"][name] = dict(entry, lengths={k: len(v) for k, v in snap.items()},
                                       measurements=counts.copy(), run_id="synthetic-" + name)
        if name in DIRECT:
            self.pair["mixed"][name] = counts.copy()
        elif name != "previous":
            self.pair["loader"]["rows"][name] = dict(counts, code=entry["input_code"],
                                                     data=entry["input_data"], copied=entry["copied"],
                                                     runtime_data=entry["published_data"])

    def bind(self):
        current = self.here / "PAIR.json"
        write_json(current, self.pair)
        self.obs["pair"] = sha(current.read_bytes())
        write_json(self.obs_path, self.obs)

    def rewrite(self, name, **replacement):
        self.record(name, **replacement)
        self.bind()

    def audit(self, **kwargs):
        return loader.verify(self.capture, self.here, self.parent_here, **kwargs)

    def reject(self, pattern, **kwargs):
        with self.assertRaisesRegex(loader.EvidenceError, pattern):
            self.audit(**kwargs)

    def test_complete_matrix_and_external_code(self):
        paths = {}
        for param, role in (("child_code", "W29"), ("parent_code", "W28"), ("shipping_code", "stock")):
            paths[param] = self.root / (param + ".bin")
            paths[param].write_bytes(self.code[role])
        report = self.audit(**paths, obs_sha256=sha(self.obs_path.read_bytes()))
        self.assertEqual((report["accepted"], report["rejected"]), (3, 5))
        self.assertEqual(report["accepted_by_cohort"], {"W29": 2, "W28": 1})
        self.assertEqual((report["capture_files_checked"], report["sidecars_checked"]), (48, 8))
        self.assertTrue(report["candidate_repeated_identical"])
        self.assertEqual(report["raw_data_descriptor_offset"], DESCRIPTOR)
        self.assertEqual(report["one_bit_damage"], dict(bits=1, byte_offset=73, xor_mask=8,
                                                       descriptor_unchanged=True))
        self.assertEqual(set(report["external_code_cohorts_checked"]), {"W29", "W28", "stock"})
        self.assertEqual(report["pointer_offsets"], {"status": "not-checked", "checks": []})
        self.assertIs(report["physical"], False)
        self.assertIs(report["production_selected"], False)
        cases = report["cases"]
        self.assertEqual(set(cases), set(ROLES))
        self.assertEqual(len({c["run_id"] for c in cases.values()}), 8)
        for name, roles in ROLES.items():
            with self.subTest(case=name):
                case = cases[name]
                self.assertEqual((case["code_cohort"], case["raw_data_cohort"]), roles)
                accepted = name in ACCEPTS
                self.assertEqual(case["measurements"], OK if accepted else NO)
                self.assertIs(case["code_unchanged"], not accepted)
                self.assertIs(case["data_unchanged"], not accepted)
                self.assertEqual(case["sha256"]["input_data"], sha(self.raw[roles[1]]))
                self.assertEqual(case["initialized_data_sha256"],
                                 sha(self.runtime[roles[1]]) if accepted else None)
        self.reject("stock: supplied CODE differs", shipping_code=paths["parent_code"])

    def test_full_files_even_for_counter_only_mixes(self):
        path = self.capture / "new-code-parent-data" / "DATA-published.bin"
        good = path.read_bytes()
        path.unlink()
        self.reject(r"DATA-published\.bin: required regular file missing")
        for broken in (good[:-1], good + b"\0"):
            with self.subTest(length=len(broken)):
                path.write_bytes(broken)
                self.reject(r"DATA-published\.bin: expected 25728 bytes")

    def test_same_length_tamper(self):
        path = self.capture / "mixed-data" / "CODE-copied.bin"
        path.write_bytes(flip(path.read_bytes(), CODE_N - 1, 1))
        self.reject(r"mixed-data/CODE-copied\.bin capture SHA-256")

    def test_sidecar_is_exactly_ten_typed_counters(self):
        path = self.capture / "candidate" / "row.json"
        for changes in ({"checked_pair": 1}, {"copies": 2.0}, {"requests": 1}, {"input_code": "extra"}):
            with self.subTest(changes=changes):
                write_json(path, dict(OK, **changes))
                self.reject(r"candidate/row\.json ten counters")
        path.write_text('{"requests":2,"requests":2}', encoding="utf-8")
        self.reject("duplicate JSON key")
        path.write_text('{"copies": 1e999}', encoding="utf-8")
        self.reject("non-finite JSON number")

    def test_counter_and_run_id_links(self):
        prev = self.obs["cases"]["previous"]["measurements"]
        prev["copies"] = 0
        self.bind()
        self.reject("previous observation counters")
        prev["copies"] = 2
        same = self.obs["cases"]["repeated"]
        original = same["run_id"]
        same["run_id"] = self.obs["cases"]["candidate"]["run_id"]
        self.bind()
        self.reject("repeated: missing/duplicate run ID")
        same["run_id"] = original
        self.pair["mixed"]["parent-code-new-data"]["io_writes"] = 1
        self.bind()
        self.reject("parent-code-new-data W29 PAIR counters")

    def test_rehashed_refusal_cannot_change_either_destination(self):
        name = "parent-code-new-data"
        for key, buf in (("copied", self.before_code), ("published_data", self.before_data)):
            with self.subTest(image=key):
                self.rewrite(name, **{key: flip(buf, len(buf) - 1, 2)})
                self.reject("rejection changed a destination")
                self.rewrite(name, **{key: buf})
        other_baseline = flip(self.before_data, DATA_N - 1, 1)
        self.rewrite(name, before_data=other_baseline, published_data=other_baseline)
        self.reject("initial destinations differ from candidate")

    def test_rehashed_acceptance_checks_copy_initialization_and_repeat(self):
        self.rewrite("candidate", copied=flip(self.code["W29"], 12, 2))
        self.reject("incorrect CODE copy")
        self.rewrite("candidate", copied=self.code["W29"], published_data=self.raw["W29"])
        self.reject("missing initialized DATA publication")
        self.rewrite("candidate", published_data=flip(self.runtime["W29"], 4, 0x10))
        self.reject("candidate/repeated capture bytes differ")

    def test_rehashed_bad_damage_patterns(self):
        clean = self.raw["W29"]
        for bad, pattern in ((clean, "not exactly one bit"),
                             (flip(clean, 73, 3), "not exactly one bit"),
                             (flip(flip(clean, 73, 1), 74, 4), "not exactly one bit"),
                             (flip(clean, DESCRIPTOR, 1), "outside the raw DATA payload")):
            with self.subTest(pattern=pattern):
                self.rewrite("corrupt-data-payload", input_data=bad)
                self.reject(pattern)

    def test_rehashed_stock_and_direct_parent_cannot_be_swapped(self):
        self.rewrite("mixed-code", input_data=self.raw["W28"])
        self.reject("mixed-code stock data cohort")
        self.rewrite("mixed-code", input_data=self.raw["stock"])
        self.rewrite("parent-code-new-data", input_code=self.code["stock"])
        self.reject("parent-code-new-data W28 code cohort")
        self.rewrite("parent-code-new-data", input_code=self.code["W28"])
        self.pair["loader"]["rows"]["parent"] = self.old["loader"]["rows"]["candidate"]
        self.bind()
        self.reject("historical stock comparator row")

    def test_previous_publication_is_pinned_to_w28_candidate(self):
        self.rewrite("previous", published_data=self.runtime["W29"])
        self.reject("previous PAIR row")

    def test_w28_raw_pin_even_if_all_links_rewritten(self):
        raw = self.parent_path.read_bytes() + b"\n"
        self.parent_path.write_bytes(raw)
        self.pair["build"]["parent"] = self.obs["previous"] = sha(raw)
        self.bind()
        self.reject("W28 PAIR raw pin")

    def test_lineage_source_observer_and_scope(self):
        for obj, key, value, message in (
                (self.pair["build"], "parent_code", sha(self.code["stock"]), "W29 direct-parent links"),
                (self.obs, "previous", self.obs["pair"], "observation PAIR links"),
                (self.pair["loader"], "kernel_source", sha(b"other source"), "checked Linux source pin"),
                (self.obs, "observer", sha(b"other observer"), "observation observer/source links"),
                (self.obs, "physical", 0, "must be nonphysical"),
                (self.pair["loader"], "production_selected", True, "not production selected")):
            with self.subTest(key=key):
                old = obj[key]
                obj[key] = value
                self.bind()
                self.reject(message)
                obj[key] = old

    def test_optional_observation_pin_covers_raw_bytes(self):
        raw = self.obs_path.read_bytes()
        self.obs_path.write_bytes(raw + b"\n")
        self.reject("W29 LOADER_OBS raw pin", obs_sha256=sha(raw))
        self.assertEqual(self.audit()["capture_files_checked"], 48)

    def test_optional_words_use_distinct_data_images_and_little_endian(self):
        path = self.root / "words.json"
        checks = [dict(case="candidate", image="input_data", offset=32,
                       base=0x61616100, target_offset=0x61),
                  dict(case="candidate", image="published_data", offset=32,
                       base=0x11223300, target_offset=0x44)]
        write_json(path, {"checks": checks})
        words = self.audit(pointers=path)["pointer_offsets"]
        self.assertEqual(words["status"], "verified-supplied-words")
        self.assertEqual([word["target_offset"] for word in words["checks"]], [0x61, 0x44])
        checks[1]["target_offset"] = 0x45
        write_json(path, {"checks": checks})
        self.reject("pointer check 1: target offset mismatch", pointers=path)
        checks[1]["offset"] = DATA_N
        write_json(path, {"checks": checks})
        self.reject("out-of-range/unaligned file offset", pointers=path)


if __name__ == "__main__":
    unittest.main()
