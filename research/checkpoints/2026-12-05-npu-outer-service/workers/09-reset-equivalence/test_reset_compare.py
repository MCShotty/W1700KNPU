"""Offline tests: invented JSON values exercise the receipt contract, not a device."""
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import reset_compare as cmp


def encode(doc):
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def digest(raw):
    return sha256(raw).hexdigest()


def tag(label):
    return digest(("synthetic test only: " + label).encode("utf-8"))


def image(label):
    return cmp.Publication(tag(label + " CODE"), tag(label + " raw DATA"), tag(label + " runtime DATA"))


def spans(i):
    return {"code": {"base": 0x1000, "bytes": 4096, "sha256": i.code},
            "runtime_data": {"base": 0x4000, "bytes": 64, "sha256": i.runtime_data}}


def publication_row(i):
    return dict(code=i.code, copied=i.code, data=i.raw_data, runtime_data=i.runtime_data,
                checked_pair=True, exposed=True, published=True, result=0, copies=2,
                io_reads=19, io_writes=14, module_pins=1, requests=2, random_calls=1)


class Fixture:
    def __init__(self):
        self.pred = image("W23 forward")
        self.child = image("W24 child")
        self.selected = image("selected")
        self.full_pair = {
            "build": {"code": self.pred.code, "data": self.pred.raw_data},
            "loader": {"rows": {"candidate": publication_row(self.pred)}},
        }
        self.publisher_pair = encode({"test_only": "publisher PAIR reference"})
        startup = ["hart2_entry", "worker", "gate_core2_startup_site", "gate_core2_startup"]
        sites = dict(zip(startup, [0x2100, 0x2200, 0x2300, 0x2400]))
        sites.update(gate_core2_outer=0x2500, gate_core2_outer_site=0x2510,
                     gate_core2_idle=0x2600, gate_core2_idle_site=0x2610,
                     rx_service=0x84009DA4, original_publish=0x2700, original_writer=0x2710,
                     source_publish=0x84057200, source_writer=0x84057400)
        row = dict(
            pre=spans(self.pred), allocated_id_count=2048, descriptor_count=8192,
            descriptor_events=tag("descriptor events"), pop_port_trace=tag("pop sequence"), l2=tag("complete L2"),
            first_site_per_hart=[[2, name, sites[name]] for name in startup],
            observed_sites={name: int(name in startup) for name in sites},
            terminal_pcs={str(i): (0x2800 if i == 0 else 0x2810) for i in range(8)},
            gate=[dict(label=name, pc=0x100 + i * 4, ra=0x200, sp=0x400)
                  for i, name in enumerate(("public", "gate_call", "gate"))],
            initializers=[dict(role=name, args=args, pc=0x300 + i * 4, ra=0x500, sp=0x390, returned=i)
                          for i, (name, args) in enumerate((
                              ("fill", [0x500, 0, 32]), ("anchors", []), ("strided", []),
                              ("lookup", [0x300, 1, 3]), ("lookup", [0x300, 1, 4]), ("ids", []), ("rx", []),
                          ))],
            parked_samples=[dict(admission=0, parked=[1] * 8) for _ in range(5)],
        )
        # Only field paths used by the producers are modeled. The opaque marker
        # illustrates that the full archived objects are referenced, not expanded.
        self.w22 = {"views": {"child": {
            "pops": row["allocated_id_count"], "descriptor_event_count": row["descriptor_count"],
            "descriptor_events_sha256": row["descriptor_events"], "gate": deepcopy(row["gate"]),
            "source_calls": deepcopy(row["initializers"]), "closed_samples": deepcopy(row["parked_samples"]),
            "footprint": {"l2_sha256": row["l2"], "fixture_marker": "opaque non-projected field"},
        }}, "pops": {"child": {"normalized": row["pop_port_trace"], "fixture_marker": 56}}}
        flags = {"observer_writes": False, "forced_ready": False, "physical": False}
        self.w23 = dict(flags, schema="w23-band-cold/v1", scope="three-loader-resets/closed-worker/normal-cpu-only",
                        cohorts={name: deepcopy(row) for name in ("w22", "publisher", "forward")},
                        sites=sites, full_pair=digest(encode(self.full_pair)),
                        publisher_pair=digest(self.publisher_pair), w22_boot=digest(encode(self.w22)))
        for name in ("w22", "publisher"):
            self.w23["cohorts"][name]["pre"] = spans(image(name))
        self.pair = {
            "physical": False, "production_selected": False, "mixed": {},
            "build": {
                "parent": self.w23["full_pair"], "parent_code": self.pred.code, "parent_data": self.pred.raw_data,
                "code": self.child.code, "data": self.child.raw_data, "source_lock": tag("source lock"),
                "caller_links": {"0x8400ed8e": "0x8400ed92", "0x8400edd8": "0x8400eddc"},
                "fallback": "original first instruction then native +4", "source_selectors": [0, 1],
                "externals": {"w23_band_forward": 0x84057400, "w23_band_publish": 0x84057200,
                              "w24_native_after_first": 0x84009DA8},
                "sections": {name: dict(pc=pc, bytes=size, sha256=tag(name)) for name, pc, size in (
                    (".outer_entry", 0x84009DA4, 4), (".outer_dispatch", 0x84058800, 20),
                    (".outer_text", 0x84058814, 490),
                )},
            },
            "loader": dict(binary=tag("loader binary"), kernel_source=tag("loader source"),
                           production_selected=False, rows={
                               "candidate": publication_row(self.child), "repeated": publication_row(self.child),
                               "parent": publication_row(self.selected),
                           }),
        }
        new_sites = {"outer_dispatch": 0x84058800, "outer_c": 0x84058814}
        self.w24 = dict(flags, schema="w24-outer-cold/v1", scope="two-loader-resets/normal-cold/no-service-injection",
                        sites=dict(sites, **new_sites), cohorts={name: deepcopy(row) for name in ("parent", "child")},
                        previous=digest(encode(self.w23)), pair=digest(encode(self.pair)))
        for r in self.w24["cohorts"].values():
            r["observed_sites"].update(dict.fromkeys(new_sites, 0))
        self.w24["cohorts"]["child"]["pre"] = spans(self.child)
        self.pins = cmp.Pins(self.w24["previous"], self.child, tag("loader binary"),
                             tag("loader source"), tag("source lock"))

    def kwargs(self, **overrides):
        return dict(dict(w23_boot=encode(self.w23), w24_boot=encode(self.w24),
                         w23_full_pair=encode(self.full_pair), w24_pair=encode(self.pair),
                         w22_boot=encode(self.w22), w23_publisher_pair=self.publisher_pair,
                         pins=self.pins), **overrides)

    def compare(self, **overrides):
        return cmp.compare_receipts(**self.kwargs(**overrides))

    def bind_w24_pair(self):
        self.w24["pair"] = digest(encode(self.pair))

    def bind_w23(self):
        self.w24["previous"] = digest(encode(self.w23))
        self.pins = replace(self.pins, w23_boot=self.w24["previous"])


class ComparisonTests(unittest.TestCase):
    def assert_mismatch(self, f, path, **overrides):
        with self.assertRaises(cmp.Mismatch) as caught:
            f.compare(**overrides)
        self.assertEqual(caught.exception.path, path)
        return str(caught.exception)

    def test_exact_match_reports_measurements_and_distinct_publications(self):
        f = Fixture()
        report = f.compare()
        prior = f.w23["cohorts"]["forward"]
        self.assertEqual(report["status"], "match")
        self.assertEqual(report["equal_observations"], {k: v for k, v in prior.items() if k != "pre"})
        pub = report["publications"]
        self.assertEqual(pub["w23.forward"], pub["w24.parent"])
        self.assertEqual(pub["w24.child"]["pre"], spans(f.child))
        self.assertEqual(pub["w24.child"]["raw_data_sha256"], f.child.raw_data)
        self.assertNotEqual(f.child.runtime_data, f.child.raw_data)
        self.assertEqual(report["added_sites"], {"outer_c": 0x84058814, "outer_dispatch": 0x84058800})
        self.assertEqual(report["added_entry_counts"], dict.fromkeys(("parent", "child"),
                                                                     {"outer_c": 0, "outer_dispatch": 0}))
        self.assertEqual(report["controls"], dict(physical=False, forced_ready=False, observer_writes=False))
        self.assertEqual(report["references"]["w23_full_pair"], digest(encode(f.full_pair)))
        self.assertEqual(report["references"]["w24_pair"], digest(encode(f.pair)))
        self.assertEqual(report["references"]["w24_boot"], digest(encode(f.w24)))
        self.assertEqual(report["references"]["w22_boot"], digest(encode(f.w22)))
        self.assertEqual(report["optional_files_verified"], dict(w23_publisher_pair=True, w22_boot=True))
        provenance = report["provenance"]
        self.assertFalse(provenance["producer_checks_replayed"])
        self.assertEqual(provenance["w22_projection_paths"]["pop_port_trace"], "pops.child.normalized")
        self.assertEqual(provenance["w22_projection_paths"]["l2"], "views.child.footprint.l2_sha256")
        self.assertIn("per-lock histories", " ".join(report["coverage_limits"]))

    def test_optional_archives_are_not_claimed_as_read(self):
        f = Fixture()
        report = f.compare(w22_boot=None, w23_publisher_pair=None)
        self.assertEqual(report["references"]["w22_boot"], f.w23["w22_boot"])
        self.assertEqual(report["references"]["w23_publisher_pair"], f.w23["publisher_pair"])
        self.assertEqual(report["optional_files_verified"], dict(w23_publisher_pair=False, w22_boot=False))

    def test_each_cohort_is_compared_not_just_the_child_or_one_sample(self):
        cases = (
            ("allocated_id_count", lambda r: r.update(allocated_id_count=2047)),
            ("descriptor_count", lambda r: r.update(descriptor_count=8191)),
            ("descriptor_events", lambda r: r.update(descriptor_events=tag("other descriptor order"))),
            ("pop_port_trace", lambda r: r.update(pop_port_trace=tag("other pop history"))),
            ("l2", lambda r: r.update(l2=tag("other L2 contents"))),
            ("gate[1].ra", lambda r: r["gate"][1].update(ra=12)),
            ("gate[0].pc", lambda r: r["gate"][0].update(pc=float(r["gate"][0]["pc"]))),
            ("initializers[4].args[2]", lambda r: r["initializers"][4]["args"].__setitem__(2, 3)),
            ("initializers[6].returned", lambda r: r["initializers"][6].update(returned=7)),
            ("parked_samples", lambda r: r["parked_samples"].pop()),
            ("parked_samples[3].admission", lambda r: r["parked_samples"][3].update(admission=1)),
            ("parked_samples[4].parked[7]", lambda r: r["parked_samples"][4]["parked"].__setitem__(7, True)),
            ("terminal_pcs.2", lambda r: r["terminal_pcs"].update({"2": r["first_site_per_hart"][1][2]})),
            ("first_site_per_hart[0][1]", lambda r: r["first_site_per_hart"].reverse()),
            ("first_site_per_hart[0][2]", lambda r: r["first_site_per_hart"][0].__setitem__(2, 0x2810)),
            ("observed_sites.rx_service", lambda r: r["observed_sites"].update(rx_service=1)),
            ("observed_sites.outer_dispatch", lambda r: r["observed_sites"].update(outer_dispatch=False)),
            ("observed_sites.outer_c", lambda r: r["observed_sites"].update(outer_c=1)),
        )
        for cohort in ("parent", "child"):
            for path, mutate in cases:
                with self.subTest(cohort=cohort, path=path):
                    f = Fixture()
                    mutate(f.w24["cohorts"][cohort])
                    self.assert_mismatch(f, f"w24.cohorts.{cohort}.{path}")

    def test_missing_and_additional_fields_are_not_projected_away(self):
        cases = (
            ("w24", lambda d: d.pop("observer_writes")),
            ("w24", lambda d: d.update(another_control=False)),
            ("w24.cohorts", lambda d: d["cohorts"].pop("parent")),
            ("w24.cohorts", lambda d: d["cohorts"].update(extra=d["cohorts"]["child"])),
            ("w24.sites", lambda d: d["sites"].update(unexpected=0x1020)),
            ("w24.sites", lambda d: d["sites"].pop("outer_dispatch")),
            ("w24.cohorts.child", lambda d: d["cohorts"]["child"].pop("l2")),
            ("w24.cohorts.child", lambda d: d["cohorts"]["child"].update(extra={})),
            ("w24.cohorts.child.terminal_pcs", lambda d: d["cohorts"]["child"]["terminal_pcs"].pop("7")),
            ("w24.cohorts.child.parked_samples[0]",
             lambda d: d["cohorts"]["child"]["parked_samples"][0].update(guessed=1)),
            ("w24.cohorts.child.parked_samples[0].parked",
             lambda d: d["cohorts"]["child"]["parked_samples"][0]["parked"].append(1)),
            ("w24.cohorts.child.observed_sites", lambda d: d["cohorts"]["child"]["observed_sites"].pop("outer_c")),
            ("w24.cohorts.child.pre.runtime_data", lambda d: d["cohorts"]["child"]["pre"]["runtime_data"].pop("bytes")),
        )
        for path, mutate in cases:
            with self.subTest(path=path, mutate=mutate):
                f = Fixture()
                mutate(f.w24)
                self.assert_mismatch(f, path)

    def test_exact_schema_scope_controls_and_code_hooks(self):
        for name, wrong in (("schema", "w23-band-cold/v1"), ("scope", "forced-ready"),
                            ("forced_ready", True), ("observer_writes", True), ("physical", True),
                            ("forced_ready", 0)):
            with self.subTest(name=name, wrong=wrong):
                f = Fixture()
                f.w24[name] = wrong
                self.assert_mismatch(f, "w24." + name)
        for name in ("outer_c", "outer_dispatch", "worker", "rx_service"):
            with self.subTest(site=name):
                f = Fixture()
                f.w24["sites"][name] += 2
                self.assert_mismatch(f, "w24.sites." + name)
        f = Fixture()
        f.w24["cohorts"]["parent"]["first_site_per_hart"].append([2, "outer_c", f.w24["sites"]["outer_c"]])
        self.assert_mismatch(f, "w24.cohorts.parent.first_site_per_hart")

    def test_references_are_over_file_bytes(self):
        f = Fixture()
        for name, path, raw in (
            ("w23_boot", "w23.sha256", encode(f.w23)),
            ("w24_pair", "w24.pair", encode(f.pair)),
            ("w23_full_pair", "w23.full_pair", encode(f.full_pair)),
            ("w22_boot", "w23.w22_boot", encode(f.w22)),
            ("w23_publisher_pair", "w23.publisher_pair", f.publisher_pair),
        ):
            with self.subTest(name=name):
                self.assert_mismatch(f, path, **{name: raw + b"\n"})
        f.w24["previous"] = tag("not the W23 BOOT")
        self.assert_mismatch(f, "w24.previous")

    def test_digest_link_alone_cannot_switch_the_w23_reference(self):
        f = Fixture()
        f.w23["cohorts"]["forward"]["terminal_pcs"]["2"] += 2
        f.w24["previous"] = digest(encode(f.w23))
        self.assert_mismatch(f, "w23.sha256")

    def test_other_w23_cohorts_must_match_non_pre(self):
        f = Fixture()
        f.w23["cohorts"]["publisher"]["l2"] = tag("bad publisher L2")
        f.bind_w23()  # Explicit test-only trust anchor for this alternate JSON.
        self.assert_mismatch(f, "w23.cohorts.publisher.l2")

    def test_external_projection_check_even_if_the_reference_is_consistent(self):
        for field, path in (("l2_sha256", "views.child.footprint.l2_sha256"), ("normalized", "pops.child.normalized")):
            f = Fixture()
            summary = f.w22["pops"]["child"] if field == "normalized" else f.w22["views"]["child"]["footprint"]
            summary[field] = tag(field + " differs")
            f.w23["w22_boot"] = digest(encode(f.w22))
            f.bind_w23()
            with self.subTest(path=path):
                self.assert_mismatch(f, "w22_boot." + path)

    def test_rejects_wrong_cpu_publication_or_changed_span(self):
        f = Fixture()
        f.w24["cohorts"]["parent"]["pre"] = spans(f.selected)
        self.assert_mismatch(f, "w24.cohorts.parent.pre.code.sha256")
        f = Fixture()
        f.w24["cohorts"]["child"]["pre"] = spans(f.pred)
        self.assert_mismatch(f, "w24.cohorts.child.pre.code.sha256")
        f = Fixture()
        f.w24["cohorts"]["child"]["pre"]["runtime_data"]["sha256"] = f.child.raw_data
        self.assert_mismatch(f, "w24.cohorts.child.pre.runtime_data.sha256")
        f = Fixture()
        f.w24["cohorts"]["child"]["pre"]["code"]["bytes"] += 4
        self.assert_mismatch(f, "w24.cohorts.child.pre.code.bytes")

    def test_rejects_coherent_redigested_child_substitution(self):
        for field, path in (("code", "build.code"), ("raw_data", "build.data"),
                            ("runtime_data", "loader.rows.candidate.runtime_data")):
            with self.subTest(field=field):
                f = Fixture()
                wrong = replace(f.child, **{field: tag("substitute " + field)})
                f.pair["build"].update(code=wrong.code, data=wrong.raw_data)
                f.pair["loader"]["rows"].update(candidate=publication_row(wrong), repeated=publication_row(wrong))
                f.w24["cohorts"]["child"]["pre"] = spans(wrong)
                f.bind_w24_pair()
                self.assert_mismatch(f, "w24_pair." + path)

    def test_checked_pair_claims_and_predecessor_links_are_checked(self):
        for key, value in (("parent", tag("other FULL_PAIR")), ("parent_code", tag("other CODE")),
                           ("parent_data", tag("other raw DATA")), ("source_selectors", [0, 1, 2]),
                           ("source_lock", tag("different build inputs"))):
            with self.subTest(build_field=key):
                f = Fixture()
                f.pair["build"][key] = value
                f.bind_w24_pair()
                self.assert_mismatch(f, "w24_pair.build." + key)
        for key, value in (("checked_pair", False), ("exposed", False), ("published", False),
                           ("result", True), ("copied", tag("different bytes")), ("copies", 0)):
            with self.subTest(loader_field=key):
                f = Fixture()
                for row in ("candidate", "repeated"):
                    f.pair["loader"]["rows"][row][key] = value
                f.bind_w24_pair()
                self.assert_mismatch(f, "w24_pair.loader.rows.candidate." + key)
        f = Fixture()
        f.pair["loader"]["binary"] = tag("different loader")
        f.bind_w24_pair()
        self.assert_mismatch(f, "w24_pair.loader.binary")

    def test_json_duplicate_keys_and_invalid_syntax_fail_closed(self):
        f = Fixture()
        raw = encode(f.w24)
        for bad in (b'{"forced_ready": true, ' + raw[1:], b'{"x": NaN}', b'[]', b'{', b'\xff'):
            with self.subTest(bad=bad[:48]):
                self.assert_mismatch(f, "w24", w24_boot=bad)


class CLITests(unittest.TestCase):
    @staticmethod
    def invoke(args):
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = cmp.main(args)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_cli_match_mismatch_and_missing_file(self):
        f = Fixture()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            w23, w24 = root / "prior", root / "current"
            w23.mkdir()
            w24.mkdir()
            old = root / "w22-boot.json"
            for path, raw in ((w23 / "BOOT.json", encode(f.w23)), (w23 / "FULL_PAIR.json", encode(f.full_pair)),
                              (w23 / "PAIR.json", f.publisher_pair), (w24 / "BOOT.json", encode(f.w24)),
                              (w24 / "PAIR.json", encode(f.pair)), (old, encode(f.w22))):
                path.write_bytes(raw)
            with patch.object(cmp, "CHECKPOINT_PINS", f.pins), patch.dict(os.environ, {
                "W24_ROOT": str(root), "W23_HERE": str(w23), "W24_HERE": str(w24),
            }):
                code, out, err = self.invoke(["--w22-boot", str(old)])
                self.assertEqual((code, err), (0, ""))
                self.assertEqual(json.loads(out)["optional_files_verified"],
                                 dict(w22_boot=True, w23_publisher_pair=True))

                f.w24["cohorts"]["child"]["observed_sites"]["outer_c"] = 1
                (w24 / "BOOT.json").write_bytes(encode(f.w24))
                code, out, err = self.invoke(["--w23-here", str(w23), "--w24-here", str(w24)])
                self.assertEqual((code, out), (1, ""))
                self.assertEqual(json.loads(err)["path"], "w24.cohorts.child.observed_sites.outer_c")

                (w24 / "BOOT.json").unlink()
                code, out, err = self.invoke([])
                self.assertEqual((code, out), (1, ""))
                self.assertEqual(json.loads(err)["path"], str(w24 / "BOOT.json"))


if __name__ == "__main__":
    unittest.main()
