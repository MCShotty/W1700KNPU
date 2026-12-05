"""Synthetic loader contract fixtures. All byte objects are inert, short strings."""
import base64
from copy import deepcopy
import hashlib
import re
import unittest

from loader_result import CheckError, verify


ACCEPT = ("candidate", "previous", "repeated")
REFUSE = ("mixed-code", "mixed-data", "corrupt-data-payload",
          "new-code-parent-data", "parent-code-new-data")


def add_blob(blobs, content):
    pin = hashlib.sha256(content).hexdigest()
    blobs[pin] = base64.b64encode(content).decode("ascii")
    return pin


def fixture():
    """Return separate policy/evidence documents suitable for the synthetic profile."""
    blobs = {}
    binary = add_blob(blobs, b"synthetic observer identity (not executable)")
    kernel = add_blob(blobs, b"synthetic checked source identity")
    prefix = b"payload prefix"

    def raw_pair(label):
        code = add_blob(blobs, label * 16)
        data = prefix + bytes(64) + bytes.fromhex(code) + b"end"
        return code, data

    def pin_generation(code, data):
        # Invented one-byte normalization for this example, not a real DATA layout.
        expected_runtime = b"!" + data[1:]
        return dict(code=code, data=add_blob(blobs, data), runtime_data=add_blob(blobs, expected_runtime))

    ccode, cdata = raw_pair(b"C")
    vcode, vdata = raw_pair(b"V")
    rcode, rdata = raw_pair(b"R")
    candidate = pin_generation(ccode, cdata)
    previous = pin_generation(vcode, vdata)
    reference = dict(code=rcode, data=add_blob(blobs, rdata))
    corrupt = add_blob(blobs, bytes([cdata[0] ^ 1]) + cdata[1:])
    initial_code = add_blob(blobs, b"\xa5" * 16)
    initial_data = add_blob(blobs, b"\xa5" * len(cdata))
    policy = dict(format="loader-policy-v1", binary=binary, kernel_source=kernel,
                  candidate=candidate, previous=previous, reference=reference,
                  descriptor_offset=len(prefix), corrupt_data=corrupt)

    def accepted(name, pins):
        return dict(run_id="example:" + name, binary=binary, kernel_source=kernel, **pins,
                    copied=pins["code"], result=0, requests=2, checked_pair=True,
                    copies=2, io_reads=19, io_writes=14, module_pins=1, random_calls=1,
                    published=True, exposed=True)

    def refused(name, code, data):
        return dict(run_id="example:" + name, binary=binary, kernel_source=kernel,
                    code=code, data=data, copied=initial_code, runtime_data=initial_data,
                    result=-22, requests=2, checked_pair=False, copies=0, io_reads=0,
                    io_writes=0, module_pins=0, random_calls=0, published=False, exposed=False)

    rows = dict(candidate=accepted("candidate", candidate), previous=accepted("previous", previous),
                repeated=accepted("repeated", candidate))
    for name, code, data in (
        ("mixed-code", ccode, reference["data"]),
        ("mixed-data", rcode, candidate["data"]),
        ("corrupt-data-payload", ccode, corrupt),
        ("new-code-parent-data", ccode, previous["data"]),
        ("parent-code-new-data", vcode, candidate["data"]),
    ):
        rows[name] = refused(name, code, data)
    bundle = dict(format="loader-evidence-v1", physical=False, production_selected=False,
                  loader=dict(binary=binary, kernel_source=kernel, production_selected=False, rows=rows),
                  blobs=blobs)
    return policy, bundle


class ReplayTests(unittest.TestCase):
    def setUp(self):
        self.policy, self.evidence = fixture()
        self.rows = self.evidence["loader"]["rows"]
        self.blobs = self.evidence["blobs"]

    def verify(self):
        return verify(self.policy, self.evidence, profile="synthetic")

    def rejected(self, message):
        with self.assertRaisesRegex(CheckError, re.escape(message)):
            self.verify()

    def test_complete_matrix_and_no_input_mutation(self):
        before = deepcopy((self.policy, self.evidence))
        report = self.verify()
        self.assertEqual(report.accepted, ACCEPT)
        self.assertEqual(report.refused_without_side_effects, REFUSE)
        self.assertEqual((self.policy, self.evidence), before)

    def test_exact_matrix_no_missing_case(self):
        del self.rows["parent-code-new-data"]
        self.rejected("missing ['parent-code-new-data']")

    def test_previous_is_not_an_alias_for_reference(self):
        self.rows["previous"].update(self.policy["reference"])
        self.rows["previous"]["copied"] = self.policy["reference"]["code"]
        self.rejected("rows.previous.code")

    def test_fully_consistent_accepted_row_in_wrong_role(self):
        # These are valid bytes, matching reported hashes and success counters,
        # but of the wrong generation for the row name.
        self.rows["candidate"].update(self.rows["previous"], run_id="not-the-previous-id")
        self.rejected("rows.candidate.code")

    def test_mixed_rows_with_identical_status_and_buffers_are_not_interchangeable(self):
        self.rows["new-code-parent-data"], self.rows["mixed-code"] = (
            self.rows["mixed-code"], self.rows["new-code-parent-data"])
        self.rejected("rows.mixed-code.data")

    def test_bad_case_with_success_report_is_not_allowed(self):
        self.rows["mixed-data"].update(self.rows["candidate"], run_id="different-id")
        self.rejected("rows.mixed-data.result")

    def test_code_copy_must_match_content_not_just_extent(self):
        self.rows["candidate"]["copied"] = self.policy["previous"]["code"]
        self.rejected("rows.candidate.copied: not byte-identical")

    def test_published_data_is_not_raw_data_or_previous_publication(self):
        for field, generation, wrong_kind in (
            ("runtime_data", "candidate", "data"),
            ("runtime_data", "previous", "runtime_data"),
            ("data", "candidate", "runtime_data"),
        ):
            with self.subTest(field=field, generation=generation):
                self.rows["candidate"][field] = self.policy[generation][wrong_kind]
                self.rejected(f"rows.candidate.{field}")
                self.rows["candidate"][field] = self.policy["candidate"][field]

    def test_stale_publication_hash_on_different_bytes(self):
        c, p = self.policy["candidate"], self.policy["previous"]
        self.blobs[c["runtime_data"]] = self.blobs[p["runtime_data"]]
        self.rejected("SHA-256 mismatch")

    def test_repeat_with_inherited_hash_or_reused_id(self):
        self.rows["repeated"]["runtime_data"] = self.policy["previous"]["runtime_data"]
        self.rejected("rows.repeated.runtime_data")
        self.rows["repeated"]["runtime_data"] = self.policy["candidate"]["runtime_data"]
        self.rows["repeated"]["run_id"] = self.rows["candidate"]["run_id"]
        self.rejected("rows.repeated.run_id: reused capture ID")

    def test_refused_side_effect_fields_are_all_checked(self):
        wrong = dict(result=-5, requests=1, checked_pair=True, copies=1, io_reads=1,
                     io_writes=1, module_pins=1, random_calls=1, exposed=True, published=True)
        for name in REFUSE:
            for field, bad in wrong.items():
                with self.subTest(run=name, field=field):
                    old = self.rows[name][field]
                    self.rows[name][field] = bad
                    self.rejected(f"rows.{name}.{field}")
                    self.rows[name][field] = old

    def test_exact_json_types_not_truthiness_or_numeric_equality(self):
        for name, field, bad in (
            ("candidate", "result", False), ("candidate", "exposed", 1),
            ("previous", "copies", 2.0), ("previous", "module_pins", True),
            ("repeated", "requests", 1), ("candidate", "io_reads", 18),
            ("mixed-code", "copies", False), ("mixed-data", "checked_pair", 0),
            ("corrupt-data-payload", "io_reads", "0"), ("new-code-parent-data", "result", -22.0),
        ):
            with self.subTest(run=name, field=field):
                old = self.rows[name][field]
                self.rows[name][field] = bad
                self.rejected(f"rows.{name}.{field}")
                self.rows[name][field] = old

    def test_refused_outputs_must_both_still_be_full_size_sentinels(self):
        row = self.rows["new-code-parent-data"]
        for key in ("copied", "runtime_data"):
            original = row[key]
            fill = base64.b64decode(self.blobs[original])
            for raw, error in ((b"x" + fill[1:], "sentinel changed"),
                               (fill[:-1], "wrong buffer extent")):
                with self.subTest(field=key, error=error):
                    row[key] = add_blob(self.blobs, raw)
                    self.rejected(f"rows.new-code-parent-data.{key}: {error}")
                    del self.blobs[row[key]]
            row[key] = original

    def test_corruption_must_not_be_an_edit_to_descriptor_even_with_new_pin(self):
        data = base64.b64decode(self.blobs[self.policy["candidate"]["data"]])
        i = self.policy["descriptor_offset"] + 64
        variant = data[:i] + bytes([data[i] ^ 1]) + data[i + 1:]
        self.policy["corrupt_data"] = self.rows["corrupt-data-payload"]["data"] = add_blob(self.blobs, variant)
        self.rejected("expected a same-length change confined to the raw DATA payload")

    def test_freshly_hashed_wrong_raw_descriptor_is_not_lineage(self):
        original = self.policy["candidate"]["data"]
        data = base64.b64decode(self.blobs[original])
        i = self.policy["descriptor_offset"] + 64
        # Using another fixture role's CODE digest would reproduce that role's DATA.
        wrong_digest = hashlib.sha256(b"other synthetic CODE outside the three roles").digest()
        self.assertNotIn(wrong_digest.hex(), {self.policy[role]["code"]
                                            for role in ("candidate", "previous", "reference")})
        variant = data[:i] + wrong_digest + data[i + 32:]
        pin = add_blob(self.blobs, variant)
        self.policy["candidate"]["data"] = pin
        for row in self.rows.values():
            if row["data"] == original:
                row["data"] = pin
        self.rejected("candidate: raw DATA descriptor does not bind raw CODE")

    def test_actual_observer_and_source_bytes_must_be_rehashed(self):
        for key in ("binary", "kernel_source"):
            with self.subTest(field=key):
                pin = self.policy[key]
                old = self.blobs[pin]
                self.blobs[pin] = base64.b64encode(b"unrelated archived object").decode("ascii")
                self.rejected("SHA-256 mismatch")
                self.blobs[pin] = old

    def test_run_observer_cannot_be_spliced(self):
        pin = add_blob(self.blobs, b"different synthetic observer")
        self.rows["previous"]["binary"] = pin
        self.rejected("rows.previous.binary")

    def test_counters_only_not_evidence_for_the_two_cross_generation_outputs(self):
        del self.rows["parent-code-new-data"]["copied"]
        del self.rows["parent-code-new-data"]["runtime_data"]
        self.rejected("rows.parent-code-new-data: missing")

    def test_build_refusals_cannot_stand_in_for_loader_runs(self):
        self.evidence["build"] = dict(redigested_refusals=list(REFUSE), verified=True)
        self.rejected("unexpected ['build']")

    def test_no_physical_or_production_receipt(self):
        for obj, key, path in ((self.evidence, "physical", "evidence.physical"),
                               (self.evidence, "production_selected", "evidence.production_selected"),
                               (self.evidence["loader"], "production_selected", "loader.production_selected")):
            with self.subTest(field=path):
                obj[key] = True
                self.rejected(path)
                obj[key] = False


if __name__ == "__main__":
    unittest.main()
