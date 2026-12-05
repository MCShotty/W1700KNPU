"""Unit controls mutate only witness metadata; there is no provider simulation."""
import copy
from dataclasses import replace
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from provenance import (
    Capture, Event, EvidenceError, Image, Loaded, Pins, Service, Site, Step,
    Watch, check, check_host_completion, verify_host_completion,
)


def example_metadata():
    # Symbolic PCs, object IDs and invocations for testing the predicate only.
    # This is not a measured run or a provider outcome, and never feeds an adapter.
    airoha = "airoha-provider"
    sites = {
        Step.PCI_ENTRY: Site("mt7996e", ".text", 16),
        Step.RADIO_CONSTRUCTED: Site("mt7996e", ".text", 36),
        Step.MT76_ENTRY: Site("mt76", ".text", 12),
        Step.LOOKUP_ENTRY: Site(airoha, ".text", 20),
        Step.PLATFORM_USE: Site(airoha, ".text", 32),
        Step.LOOKUP_RETURN: Site(airoha, ".text", 48),
        Step.PROVIDER_ENTRY: Site(airoha, ".text", 80),
    }
    images = (Image("mt7996e", "1" * 64), Image("mt76", "2" * 64),
              Image("mt76-connac-lib", "3" * 64), Image(airoha, "4" * 64))
    guards = (Site("mt7996e", ".text", 512), Site("mt7996e", ".text", 768))
    run = "example-only"
    pci = ("pci#1",)
    mt = pci + ("mt#1",)
    get = mt + ("lookup#1",)
    rows = (
        Event(run, 10, Step.PCI_ENTRY, pci, sites[Step.PCI_ENTRY]),
        Event(run, 20, Step.RADIO_STORAGE, pci, Service.ALLOCATION, ("radio",)),
        Event(run, 30, Step.RADIO_CONSTRUCTED, pci, sites[Step.RADIO_CONSTRUCTED], ("radio",)),
        Event(run, 40, Step.MT76_ENTRY, mt, sites[Step.MT76_ENTRY], ("radio",)),
        Event(run, 50, Step.LOOKUP_ENTRY, get, sites[Step.LOOKUP_ENTRY], ("radio",)),
        Event(run, 60, Step.NODE_RESULT, get, Service.DT_NODE, ("radio", "node")),
        Event(run, 70, Step.PLATFORM_USE, get, sites[Step.PLATFORM_USE], ("node", "pdev")),
        Event(run, 80, Step.LOOKUP_RETURN, get, sites[Step.LOOKUP_RETURN], ("pdev", "context")),
        Event(run, 90, Step.PROVIDER_ENTRY, mt + ("init#1",), sites[Step.PROVIDER_ENTRY], ("context",)),
    )
    monitors = (Watch(run, guards[0], 0, 120, 0, 0), Watch(run, guards[1], 5, 100, 0, 0))
    return Capture(run, 5, 100, Loaded(run, images[::-1]), rows, monitors), Pins(images, sites, guards)


class CurrentProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.capture, self.pins = example_metadata()

    def altered_event(self, target, **changes):
        return replace(self.capture, events=tuple(
            replace(event, **changes) if event.step is target else event for event in self.capture.events
        ))

    def test_valid_symbolic_lineage_and_report_scope(self):
        report = check(self.capture, self.pins)
        self.assertEqual(json.loads(json.dumps(report)), report)
        self.assertEqual(report["window"], [5, 100])
        self.assertEqual(report["native_milestones"], 7)
        self.assertEqual(report["modeled_services"], ["kernel-allocation", "kernel-dt-node"])
        self.assertEqual(report["endpoint_sites_watched"], 2)
        self.assertEqual(report["endpoint_entries_in_window"], 0)
        self.assertEqual(report["source_matched_modules"],
                         ["airoha-provider", "mt76", "mt76-connac-lib", "mt7996e"])
        self.assertNotIn("context", json.dumps(report))

    def test_proof_requires_strict_order_inside_one_recording(self):
        rows = self.capture.events
        for bad in (
            replace(self.capture, events=rows[1:]),
            replace(self.capture, events=rows[:2] + rows[3:4] + rows[2:3] + rows[4:]),
            self.altered_event(Step.MT76_ENTRY, seq=30),  # tied with construction
            self.altered_event(Step.PROVIDER_ENTRY, seq=79),  # before lookup return
            self.altered_event(Step.LOOKUP_RETURN, run="another-capture"),
            replace(self.capture, first=10),
            replace(self.capture, last=90),
        ):
            with self.subTest(), self.assertRaisesRegex(EvidenceError, "milestones"):
                check(bad, self.pins)

    def test_not_enough_to_be_in_same_recording(self):
        for step, frames in (
            (Step.RADIO_CONSTRUCTED, ("pci#2",)),
            (Step.LOOKUP_ENTRY, ("pci#1", "mt#2", "lookup#1")),
            (Step.NODE_RESULT, ("pci#1", "mt#1", "lookup#2")),
            (Step.PROVIDER_ENTRY, ("pci#1", "mt#1", "lookup#1")),
        ):
            with self.subTest(step=step), self.assertRaisesRegex(EvidenceError, "lineage|activation"):
                check(self.altered_event(step, frames=frames), self.pins)

    def test_object_lineage_not_just_success_flags_or_matching_order(self):
        for step, objects in (
            (Step.RADIO_STORAGE, ("preconstructed",)),
            (Step.RADIO_CONSTRUCTED, ("another-radio",)),
            (Step.MT76_ENTRY, ("another-radio",)),
            (Step.PLATFORM_USE, ("other-node", "pdev")),
            (Step.LOOKUP_RETURN, ("other-pdev", "context")),
            (Step.PROVIDER_ENTRY, ("preseeded-provider",)),
            (Step.PROVIDER_ENTRY, (True,)),
        ):
            with self.subTest(step=step), self.assertRaisesRegex(EvidenceError, "object"):
                check(self.altered_event(step, objects=objects), self.pins)
        alias = self.altered_event(Step.LOOKUP_RETURN, objects=("pdev", "pdev"))
        alias = replace(alias, events=alias.events[:-1] + (replace(alias.events[-1], objects=("pdev",)),))
        with self.assertRaisesRegex(EvidenceError, "object lineage"):
            check(alias, self.pins)

    def test_model_call_cannot_replace_native_execution_and_vice_versa(self):
        for step in (Step.PCI_ENTRY, Step.MT76_ENTRY, Step.LOOKUP_ENTRY, Step.PLATFORM_USE,
                     Step.LOOKUP_RETURN, Step.PROVIDER_ENTRY):
            with self.subTest(step=step), self.assertRaisesRegex(EvidenceError, "no native hit"):
                check(self.altered_event(step, origin=Service.DT_NODE), self.pins)
        mt76 = self.pins.sites[Step.MT76_ENTRY]
        with self.assertRaisesRegex(EvidenceError, "no native hit"):
            check(self.altered_event(Step.MT76_ENTRY, origin=replace(mt76, offset=mt76.offset + 4)), self.pins)
        with self.assertRaisesRegex(EvidenceError, "wrong modeled origin"):
            check(self.altered_event(Step.NODE_RESULT, origin=self.pins.sites[Step.PLATFORM_USE]), self.pins)

    def test_link_map_must_match_all_four_independent_pins(self):
        images = self.pins.images
        for bad in (
            images[:-1],
            images + (Image("other", "f" * 64),),
            images[:-1] + (images[1],),
            images[:-1] + (replace(images[-1], sha256=images[1].sha256),),
            images[:-1] + (replace(images[-1], sha256="f" * 64),),
        ):
            with self.subTest(), self.assertRaisesRegex(EvidenceError, "module image|module set"):
                check(replace(self.capture, loaded=Loaded(self.capture.run, bad)), self.pins)
        with self.assertRaisesRegex(EvidenceError, "foreign module observation"):
            check(replace(self.capture, loaded=Loaded("previous-capture", images)), self.pins)
        wrong_owner = Site("mt76-connac-lib", ".text", 12)
        pins = replace(self.pins, sites={**self.pins.sites, Step.MT76_ENTRY: wrong_owner})
        with self.assertRaisesRegex(EvidenceError, "wrong owner module"):
            check(self.altered_event(Step.MT76_ENTRY, origin=wrong_owner), pins)

    def test_non_entry_needs_all_watches_lossless_through_stop(self):
        first, second = self.capture.watches
        for watches in ((), (first,), (first, first)):
            with self.subTest(), self.assertRaisesRegex(EvidenceError, "endpoint watch"):
                check(replace(self.capture, watches=watches), self.pins)
        for edits in (
            {"first": 6},  # even arming before PCI is too late if the recording began earlier
            {"last": 99},  # after provider entry but before recording stop
            {"lost": 1}, {"entries": 1}, {"entries": False},
            {"run": "other-capture"}, {"site": replace(second.site, offset=1)},
        ):
            with self.subTest(changed=tuple(edits)), self.assertRaisesRegex(EvidenceError, "endpoint watch"):
                check(replace(self.capture, watches=(first, replace(second, **edits))), self.pins)
        with self.assertRaisesRegex(EvidenceError, "need independently pinned endpoint guards"):
            check(self.capture, replace(self.pins, endpoint_sites=()))
        with self.assertRaisesRegex(EvidenceError, "observed endpoint entry"):
            check(self.capture, replace(self.pins, endpoint_sites=(self.pins.sites[Step.PROVIDER_ENTRY],)))


def measured_w29_path():
    configured = os.environ.get("W29_HERE")
    if configured is not None:
        # An explicitly assigned directory must contain the measured artifact.
        return Path(configured) / "HOST_COMPLETION.json"
    relative = Path("research/checkpoints/2026-12-05-npu-bootstrap-delivery/HOST_COMPLETION.json")
    for root in (Path.cwd(), *Path(__file__).resolve().parents):
        path = root / relative
        if path.is_file():
            return path
    return None


class MeasuredPredecessorTests(unittest.TestCase):
    def test_w29_host_completion_or_no_artifact(self):
        path = measured_w29_path()
        if path is None:
            # Standalone package: demonstrate fail-closed absence, no invented receipt.
            with TemporaryDirectory() as tmp, self.assertRaises(FileNotFoundError):
                check_host_completion(Path(tmp) / "HOST_COMPLETION.json")
            return
        report = check_host_completion(path)
        self.assertEqual(report, {"scope": "w29-host-completion-only", "api_order": [18, 32, 8, 23, 7, 12],
                                  "calls_by_cohort": {"child": 6, "parent": 6}})
        with self.assertRaisesRegex(EvidenceError, "need current capture"):
            check(report, example_metadata()[1])

        data = json.loads(path.read_text(encoding="utf-8"))
        reordered = copy.deepcopy(data)
        broken_link = copy.deepcopy(data)
        for side in ("child", "parent"):
            reordered["cohorts"][side][0]["events"].reverse()
            broken_link["cohorts"][side][0]["real_return"][1] += 1
        with self.assertRaisesRegex(EvidenceError, "event order"):
            verify_host_completion(reordered)
        with self.assertRaisesRegex(EvidenceError, "caller continuation"):
            verify_host_completion(broken_link)
        # Individually well-formed measurements must still agree across cohorts.
        row = data["cohorts"]["child"][0]
        digest = row["bus_reply"]
        row["bus_reply"] = ("1" if digest[0] == "0" else "0") + digest[1:]
        with self.assertRaisesRegex(EvidenceError, "cohort observations diverge"):
            verify_host_completion(data)

    def test_literal_schema_disallows_ambiguous_or_annotation_only_json(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "HOST_COMPLETION.json"
            for text in ('{"schema": 0, "schema": 1}', '{"success": true}', 'not-json'):
                path.write_text(text, encoding="utf-8")
                with self.subTest(text=text), self.assertRaises(EvidenceError):
                    check_host_completion(path)


if __name__ == "__main__":
    unittest.main()
