"""Synthetic documents and byte snapshots; no loader, device, or fixture files."""

import hashlib
import json
import unittest

from w25_loader import CheckError, verify


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def wire(doc):
    return json.dumps(doc, sort_keys=True).encode("utf-8")


def counts(ok):
    return dict(result=0 if ok else -22, checked_pair=ok, requests=2,
                copies=2 if ok else 0, io_reads=19 if ok else 0, io_writes=14 if ok else 0,
                module_pins=1 if ok else 0, random_calls=1 if ok else 0,
                exposed=ok, published=ok)


def fixture():
    c25, d25, r25 = b"W25 toy code", b"d" * 340, b"initialized W25 toy data"
    c24, d24, r24 = b"W24 code", b"p" * 352, b"initialized W24 toy data"
    cc, dc = b"comparison code", b"c" * 328
    # At decimal 292 (0x124), ASCII d (0x64) becomes e (0x65).
    damaged = b"d" * 292 + b"e" + b"d" * 47
    snapshots, cases, summaries = {}, {}, {}
    for label, code, data, runtime in (
        ("candidate", c25, d25, r25), ("repeated", c25, d25, r25),
        ("previous", c24, d24, r24),
        ("mixed-code", c25, dc, None), ("mixed-data", cc, d25, None),
        ("new-code-parent-data", c25, d24, None), ("parent-code-new-data", c24, d25, None),
        ("corrupt-data-payload", c25, damaged, None),
    ):
        ok = runtime is not None
        copied = code if ok else b"\xa5" * len(code)
        published = runtime if ok else b"\xa5" * len(data)
        snapshots[label] = dict(input_code=code, input_data=data, copied=copied,
                                published_data=published)
        cases[label] = dict({k: sha(b) for k, b in snapshots[label].items()}, measurements=counts(ok))
        summaries[label] = dict(code=sha(code), data=sha(data), copied=sha(copied),
                                runtime_data=sha(published), **counts(ok))

    binary, kernel = sha(b"toy observer identity"), sha(b"toy source identity")
    old = dict(physical=False, production_selected=False,
               build=dict(code=sha(c24), data=sha(d24), parent=sha(b"unrelated W23 manifest"),
                          parent_code=sha(b"W23 code, not comparison"),
                          parent_data=sha(b"W23 data, not comparison")),
               loader=dict(binary=binary, kernel_source=kernel, production_selected=False,
                           rows=dict(candidate=summaries["previous"].copy(),
                                     parent=dict(code=sha(cc), data=sha(dc)))))
    new = dict(physical=False, production_selected=False,
               build=dict(code=sha(c25), data=sha(d25), parent=sha(wire(old)),
                          parent_code=sha(c24), parent_data=sha(d24)),
               loader=dict(binary=binary, kernel_source=kernel, production_selected=False,
                           raw_data_descriptor_offset=320, rows=summaries),
               mixed={"new-code-parent-data": counts(False)})
    loader = dict(pair=sha(wire(new)), previous=sha(wire(old)), observer=binary, source=kernel,
                  raw_data_descriptor_offset=320, device_io="mocked by checked Linux C harness",
                  physical=False, cases=cases)
    return old, new, loader, snapshots


class LoaderTests(unittest.TestCase):
    def setUp(self):
        self.old, self.new, self.loader, self.samples = fixture()
        self.old_pin, self.new_pin = self.loader["previous"], self.loader["pair"]
        self.cases, self.rows = self.loader["cases"], self.new["loader"]["rows"]

    def repin_new(self):
        # Exercise semantics with changed *synthetic* reference docs, not just stale hashes.
        self.new_pin = self.loader["pair"] = sha(wire(self.new))

    def audit(self, snapshots=None, *, old_wire=None, loader_wire=None):
        return verify(wire(self.old) if old_wire is None else old_wire, wire(self.new),
                      wire(self.loader) if loader_wire is None else loader_wire,
                      w24_sha256=self.old_pin, w25_sha256=self.new_pin,
                      descriptor_offset=320, snapshots=snapshots)

    def test_receipt_only(self):
        r = self.audit()
        self.assertEqual(r["accepted"], ("candidate", "repeated", "previous"))
        self.assertEqual(set(r["refused"]), {"mixed-code", "mixed-data", "new-code-parent-data",
                                             "parent-code-new-data", "corrupt-data-payload"})
        self.assertEqual(len(r["prefill_pin_only"]), 10)
        self.assertEqual(r["prefill_from_length"], ())
        self.assertEqual(r["snapshots_checked"], ())
        self.assertFalse(r["one_bit_corruption_checked"])

    def test_all_byte_snapshots_and_metadata(self):
        for label, blobs in self.samples.items():
            self.cases[label]["lengths"] = {k: len(v) for k, v in blobs.items()}
            blobs["row_json"] = wire(self.cases[label]["measurements"])
        r = self.audit(self.samples)
        self.assertEqual(len(r["snapshots_checked"]), 32)
        self.assertEqual(set(r["row_json_checked"]), set(self.cases))
        self.assertEqual(len(r["prefill_from_length"]), 10)
        self.assertEqual(r["prefill_pin_only"], ())
        self.assertTrue(r["one_bit_corruption_checked"])

    def test_wrong_generation_in_each_direction_or_wrong_direct_parent(self):
        for label, field, wrong_source in (
            ("mixed-code", "input_data", "previous"),
            ("mixed-data", "input_code", "previous"),
            ("new-code-parent-data", "input_data", "mixed-code"),
            ("parent-code-new-data", "input_code", "mixed-data"),
            ("previous", "input_code", "mixed-data"),
        ):
            with self.subTest(case=label):
                row = self.cases[label]
                original = row[field]
                row[field] = self.cases[wrong_source][field]
                with self.assertRaisesRegex(CheckError, "provenance"):
                    self.audit()
                row[field] = original

    def test_missing_and_extra_cases(self):
        row = self.cases.pop("repeated")
        with self.assertRaisesRegex(CheckError, "eight case labels"):
            self.audit()
        self.cases["repeated"] = row
        self.cases["parent"] = self.cases["previous"]
        with self.assertRaisesRegex(CheckError, "eight case labels"):
            self.audit()

    def test_receipt_metadata_binding(self):
        for k, bad in (("pair", self.old_pin), ("previous", self.new_pin), ("observer", "0" * 64),
                       ("source", "0" * 64), ("raw_data_descriptor_offset", 321),
                       ("physical", 0), ("device_io", "device")):
            with self.subTest(field=k):
                original = self.loader[k]
                self.loader[k] = bad
                with self.assertRaisesRegex(CheckError, r"LOADER\." + k):
                    self.audit()
                self.loader[k] = original
        self.loader["production_selected"] = True
        with self.assertRaisesRegex(CheckError, "production_selected"):
            self.audit()

    def test_pair_hash_is_of_exact_bytes_and_parent_links_are_checked(self):
        with self.assertRaisesRegex(CheckError, "W24 PAIR document hash"):
            self.audit(old_wire=wire(self.old) + b"\n")
        for k, bad in (("parent", self.old["build"]["parent"]),
                       ("parent_data", self.old["build"]["parent_data"])):
            with self.subTest(field=k):
                saved = self.new["build"][k]
                self.new["build"][k] = bad
                self.repin_new()
                with self.assertRaisesRegex(CheckError, r"W25 build\." + k):
                    self.audit()
                self.new["build"][k] = saved

    def test_pre_copy_pre_io_and_publication_have_separate_checks(self):
        m = self.cases["corrupt-data-payload"]["measurements"]
        for k, bad, phase in (("copies", 1, "pre-copy"), ("result", 0, "pre-copy"),
                              ("io_reads", False, "pre-I/O"), ("io_writes", 1, "pre-I/O"),
                              ("module_pins", 1, "side effects"), ("random_calls", 1, "side effects"),
                              ("published", True, "side effects"), ("exposed", True, "side effects")):
            with self.subTest(field=k):
                original = m[k]
                m[k] = bad
                with self.assertRaisesRegex(CheckError, phase):
                    self.audit()
                m[k] = original

    def test_accepted_copies_and_runtime_data_are_distinct_checks(self):
        repeated = self.cases["repeated"]
        for k, bad in (("published_data", repeated["input_data"]),
                       ("published_data", self.cases["previous"]["published_data"]),
                       ("copied", self.cases["previous"]["copied"])):
            with self.subTest(field=k, bad=bad):
                original = repeated[k]
                repeated[k] = bad
                with self.assertRaisesRegex(CheckError, "accepted outputs"):
                    self.audit()
                repeated[k] = original
        self.cases["previous"]["measurements"]["requests"] = 1
        with self.assertRaisesRegex(CheckError, r"accepted\.requests"):
            self.audit()

    def test_byte_digest_and_length_conflicts(self):
        raw = self.samples["candidate"]["published_data"]
        with self.assertRaisesRegex(CheckError, "published_data digest"):
            self.audit({"candidate": {"published_data": b"x" + raw[1:]}})
        self.rows["candidate"]["lengths"] = {"runtime_data": len(raw) + 1}
        self.repin_new()
        with self.assertRaisesRegex(CheckError, "byte length conflict"):
            self.audit({"candidate": {"published_data": raw}})
        self.cases["repeated"]["lengths"] = {"published_data": len(raw)}
        with self.assertRaisesRegex(CheckError, "byte length conflict"):
            self.audit()

    def test_matching_refusal_pins_do_not_override_prefill_check(self):
        n = len(self.samples["mixed-code"]["input_data"])
        row = self.cases["mixed-code"]
        row["lengths"] = {"input_data": n}
        self.rows["mixed-code"]["runtime_data"] = row["published_data"] = sha(b"\xff" * n)
        self.repin_new()
        with self.assertRaisesRegex(CheckError, "0xa5 prefill digest"):
            self.audit()
        row["lengths"]["published_data"] = n + 1
        self.rows["mixed-code"]["runtime_data"] = row["published_data"] = sha(b"\xa5" * (n + 1))
        self.repin_new()
        with self.assertRaisesRegex(CheckError, "pre-copy published_data: byte length conflict"):
            self.audit()

    def test_prefill_requires_length_or_independent_pin(self):
        del self.rows["mixed-code"]["runtime_data"]
        self.repin_new()
        with self.assertRaisesRegex(CheckError, "need a length or trusted prefill digest"):
            self.audit()
        raw = self.samples["mixed-code"]["input_data"]
        r = self.audit({"mixed-code": {"input_data": raw}})
        self.assertIn(("mixed-code", "published_data"), r["prefill_from_length"])

    def test_corruption_relation_needs_an_endpoint_snapshot(self):
        label = "corrupt-data-payload"
        self.assertTrue(self.audit({label: {"input_data": self.samples[label]["input_data"]}})
                        ["one_bit_corruption_checked"])
        wrong = b"e" + b"d" * 339  # Same size and bit, wrong offset.
        self.rows[label]["data"] = self.cases[label]["input_data"] = sha(wrong)
        self.repin_new()
        self.assertFalse(self.audit()["one_bit_corruption_checked"])
        with self.assertRaisesRegex(CheckError, "one-bit corruption relation"):
            self.audit({"candidate": {"input_data": self.samples["candidate"]["input_data"]}})
        with self.assertRaisesRegex(CheckError, "one-bit corruption relation"):
            self.audit({label: {"input_data": wrong}})

    def test_compare_optional_sidecar_and_summary_metadata(self):
        with self.assertRaisesRegex(CheckError, r"row_json\.checked_pair"):
            self.audit({"candidate": {"row_json": wire(counts(False))}})
        self.new["mixed"]["new-code-parent-data"]["io_reads"] = 1
        self.repin_new()
        with self.assertRaisesRegex(CheckError, r"W25 mixed.*io_reads"):
            self.audit()

    def test_duplicate_json_key_is_not_silently_overwritten(self):
        with self.assertRaisesRegex(CheckError, "duplicate JSON key"):
            self.audit(loader_wire=b'{"cases":{},"cases":{}}')


if __name__ == "__main__":
    unittest.main()
