"""Synthetic receipt and passive callback tests. No emulator, loader or device."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import w25_cold as cold


def raw(value):
    return (json.dumps(value, sort_keys=True) + "\n").encode("utf-8")


def add_hit(boot, label, hart, name, n=1, *, pc=None, index=None):
    # Edit only fixture data; no simulated guest, semaphore or MMIO response.
    row = boot["cohorts"][label]
    by_site = row["site_counts_per_hart"][str(hart)]
    if by_site[name] == 0:
        entry = [hart, name, boot["sites"][name] if pc is None else pc]
        order = row["first_site_per_hart"]
        order.insert(len(order) if index is None else index, entry)
    by_site[name] += n
    row["observed_sites"][name] += n


class ColdEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.old = cold.w24_reference()
        self.pair = b'{"synthetic": "not a real W25 pair"}\n'
        self.approval = dict(schema=cold.APPROVAL_SCHEMA, pair=sha256(self.pair).hexdigest(),
                             child=dict(code="a" * 64, runtime_data="b" * 64))
        sites = cold.probe_sites()
        parent = deepcopy(self.old["cohorts"]["child"])
        parent["site_counts_per_hart"] = {str(h): dict.fromkeys(sites, 0) for h in range(8)}
        for hart, name, _ in parent["first_site_per_hart"]:
            parent["site_counts_per_hart"][str(hart)][name] = 1
        parent["observed_sites"] = dict(dict.fromkeys(sites, 0), **parent["observed_sites"])
        child = deepcopy(parent)
        for region, digest in self.approval["child"].items():
            child["pre"][region]["sha256"] = digest
        self.new = dict(schema=cold.W25_SCHEMA, scope=cold.SCOPE, pair=self.approval["pair"],
                        previous=sha256(raw(self.old)).hexdigest(), sites=sites,
                        cohorts=dict(parent=parent, child=child), forced_ready=False,
                        observer_writes=False, physical=False)

    def check(self, new=None, *, old=None, pair=None):
        return cold.compare(raw(self.old if old is None else old),
                            raw(self.new if new is None else new),
                            self.pair if pair is None else pair, raw(self.approval))

    def test_explicit_zero_is_reported_not_assigned_to_history(self):
        result = self.check()
        self.assertEqual(result["historical_return_probes"], "not instrumented")
        self.assertEqual(result["matched_added_probes"]["observed_sites"]["id_return_public"], 0)
        self.assertEqual(result["matched_added_probes"]["site_counts_per_hart"]["7"]["id_return_window"], 0)
        self.assertEqual(result["matched_added_probes"]["first_site_per_hart"], [])
        pre = result["loader_publications"]
        self.assertEqual(pre["parent"]["code"]["sha256"],
                         "493f96396713f8d23fd77ad17dc2e40a56a23624f64b88642cc1c4ea784123ab")
        self.assertEqual(pre["child"]["code"]["sha256"], "a" * 64)

    def test_matching_shared_presence_is_not_erased(self):
        for label in ("parent", "child"):
            add_hit(self.new, label, 2, "id_return_public", index=1)
            add_hit(self.new, label, 0, "native_acquire", 9)
        added = self.check()["matched_added_probes"]
        self.assertEqual(added["observed_sites"]["id_return_public"], 1)
        self.assertEqual(added["site_counts_per_hart"]["0"]["native_acquire"], 9)
        self.assertEqual(added["first_site_per_hart"], [[2, "id_return_public", 0x84004B96],
                                                      [0, "native_acquire", 0x840064B4]])

    def test_execution_fields_are_pinned_in_both_fresh_resets(self):
        baseline = self.old["cohorts"]["child"]
        parks = deepcopy(baseline["parked_samples"])
        parks[2]["parked"][5] = 0
        pcs = dict(baseline["terminal_pcs"])
        pcs["7"] += 2
        changes = dict(allocated_id_count=2047, descriptor_count=8191,
                       descriptor_events="0" * 64, pop_port_trace="1" * 64, l2="2" * 64,
                       terminal_pcs=pcs, parked_samples=parks, gate=baseline["gate"][::-1],
                       initializers=baseline["initializers"][:-1])
        for label in ("parent", "child"):
            for field, value in changes.items():
                with self.subTest(label=label, field=field):
                    bad = deepcopy(self.new)
                    bad["cohorts"][label][field] = value
                    with self.assertRaisesRegex(cold.EvidenceError, rf"W25\.cohorts\.{label}\.{field}"):
                        self.check(bad)

    def test_rehashed_shared_drift_does_not_replace_history(self):
        self.old["cohorts"]["child"]["allocated_id_count"] = 2047
        for row in self.new["cohorts"].values():
            row["allocated_id_count"] = 2047
        self.new["previous"] = sha256(raw(self.old)).hexdigest()
        with self.assertRaisesRegex(cold.EvidenceError, r"W24\.cohorts\.child\.allocated_id_count"):
            self.check()

    def test_parent_is_w24_publication_not_w24s_w23_parent(self):
        self.new["cohorts"]["parent"]["pre"] = self.old["cohorts"]["parent"]["pre"]
        with self.assertRaisesRegex(cold.EvidenceError, r"parent\.pre\.code\.sha256"):
            self.check()

    def test_child_pre_allows_only_reviewed_digest_values_at_original_extents(self):
        for region in ("code", "runtime_data"):
            for key in ("base", "bytes", "sha256"):
                with self.subTest(region=region, key=key):
                    bad = deepcopy(self.new)
                    item = bad["cohorts"]["child"]["pre"][region]
                    item[key] = "c" * 64 if key == "sha256" else item[key] + 1
                    with self.assertRaisesRegex(cold.EvidenceError, rf"child\.pre\.{region}\.{key}"):
                        self.check(bad)

    def test_candidate_cannot_self_approve_a_rehashed_pair(self):
        changed_pair = self.pair + b"\n"
        self.new["pair"] = sha256(changed_pair).hexdigest()
        with self.assertRaisesRegex(cold.EvidenceError, "W25 PAIR"):
            self.check(pair=changed_pair)

    def test_boot_pair_claim_must_bind_to_reviewed_pair(self):
        self.new["pair"] = "0" * 64
        with self.assertRaisesRegex(cold.EvidenceError, r"W25\.pair"):
            self.check()

    def test_tables_scope_and_types_are_not_negotiable(self):
        for field, wrong in (("observer_writes", True), ("forced_ready", True),
                             ("physical", 0), ("scope", "forced-reset")):
            with self.subTest(field=field):
                bad = dict(self.new, **{field: wrong})
                with self.assertRaisesRegex(cold.EvidenceError, rf"W25\.{field}"):
                    self.check(bad)
        for probe in ("rx_service", "id_return_public", "id_return_window"):
            with self.subTest(probe=probe):
                bad = deepcopy(self.new)
                sites = bad["sites"]
                if probe == "id_return_window":
                    sites[probe]["bytes"] = 4  # A point/truncated probe misses body entries.
                else:
                    sites[probe] += 2
                with self.assertRaisesRegex(cold.EvidenceError, rf"W25\.sites\.{probe}"):
                    self.check(bad)
        bad = deepcopy(self.new)
        bad["cohorts"]["child"]["allocated_id_count"] = 2048.0
        with self.assertRaisesRegex(cold.EvidenceError, "expected int, got float"):
            self.check(bad)
        bad["cohorts"]["child"]["extra_state"] = 0
        with self.assertRaisesRegex(cold.EvidenceError, "unexpected.*extra_state"):
            self.check(bad)

    def test_missing_return_probe_or_hart_is_not_a_measured_zero(self):
        for path in (("observed_sites", "id_return_public"),
                     ("site_counts_per_hart", "7", "id_return_window"),
                     ("site_counts_per_hart", "7")):
            with self.subTest(path=path):
                bad = deepcopy(self.new)
                for row in bad["cohorts"].values():
                    item = row
                    for key in path[:-1]:
                        item = item[key]
                    del item[path[-1]]
                with self.assertRaisesRegex(cold.EvidenceError, rf"missing.*{path[-1]}"):
                    self.check(bad)

    def test_shared_return_presence_and_hart_must_match(self):
        add_hit(self.new, "child", 3, "id_return_public")
        with self.assertRaisesRegex(cold.EvidenceError, r"child\.site_counts_per_hart\.3\.id_return_public"):
            self.check()
        add_hit(self.new, "parent", 4, "id_return_public")  # Same totals, wrong hart.
        with self.assertRaisesRegex(cold.EvidenceError, r"child\.site_counts_per_hart\.3\.id_return_public"):
            self.check()

    def test_legacy_hart_and_first_order_must_survive_probe_addition(self):
        bad = deepcopy(self.new)
        row = bad["cohorts"]["parent"]
        row["site_counts_per_hart"]["2"]["worker"] = 0
        row["site_counts_per_hart"]["3"]["worker"] = 1
        row["first_site_per_hart"][1][0] = 3
        with self.assertRaisesRegex(cold.EvidenceError, r"parent\.first_site_per_hart"):
            self.check(bad)
        row = self.new["cohorts"]["child"]
        row["first_site_per_hart"].reverse()
        with self.assertRaisesRegex(cold.EvidenceError, r"child\.first_site_per_hart"):
            self.check()

    def test_first_order_comparison_includes_added_probes(self):
        add_hit(self.new, "parent", 2, "id_return_public", index=1)
        add_hit(self.new, "child", 2, "id_return_public", index=2)
        with self.assertRaisesRegex(cold.EvidenceError, r"child\.first_site_per_hart"):
            self.check()

    def test_counts_totals_and_first_hits_are_cross_checked(self):
        add_hit(self.new, "child", 2, "id_return_public")
        bad = deepcopy(self.new)
        bad["cohorts"]["child"]["observed_sites"]["id_return_public"] = 0
        with self.assertRaisesRegex(cold.EvidenceError, r"observed_sites\.id_return_public"):
            self.check(bad)
        bad = deepcopy(self.new)
        order = bad["cohorts"]["child"]["first_site_per_hart"]
        order.pop()
        with self.assertRaisesRegex(cold.EvidenceError, "missing first hits"):
            self.check(bad)
        order = self.new["cohorts"]["child"]["first_site_per_hart"]
        order[-1][2] += 2
        with self.assertRaisesRegex(cold.EvidenceError, "PC outside probe"):
            self.check()

    def test_a_changed_word_or_window_entry_is_not_a_passive_addition(self):
        bad = deepcopy(self.new)
        for label in ("parent", "child"):
            add_hit(bad, label, 2, "id_return_patch")
        with self.assertRaisesRegex(cold.EvidenceError, r"id_return_patch: changed-code probe entered"):
            self.check(bad)
        # Nonzero even if it is inside the window, not at its base.
        add_hit(self.new, "child", 2, "id_return_window", pc=0x84058C16)
        with self.assertRaisesRegex(cold.EvidenceError, r"id_return_window: changed-code probe entered"):
            self.check()

    def test_duplicate_json_keys_are_rejected(self):
        duplicated = b'{"physical":false,' + raw(self.new)[1:]
        with self.assertRaisesRegex(cold.EvidenceError, "duplicate JSON key.*physical"):
            cold.compare(raw(self.old), duplicated, self.pair, raw(self.approval))

    def test_file_helper_uses_raw_link_and_does_not_modify_receipts(self):
        inputs = (raw(self.old), raw(self.new), self.pair, raw(self.approval))
        with TemporaryDirectory() as temp:
            paths = [Path(temp) / f"fixture-{i}.json" for i in range(len(inputs))]
            for path, data in zip(paths, inputs):
                path.write_bytes(data)
            self.assertEqual(cold.check_files(*paths), self.check())
            self.assertEqual(tuple(path.read_bytes() for path in paths), inputs)
            paths[0].write_bytes(inputs[0] + b"\n")  # Same object, stale raw provenance link.
            with self.assertRaisesRegex(cold.EvidenceError, r"W25\.previous"):
                cold.check_files(*paths)

    def test_passive_adapter_registers_full_range_and_only_collects_host_data(self):
        installed = {}
        token = object()
        hart = 2

        def add(kind, callback, *, begin, end):
            self.assertIs(kind, token)
            self.assertNotIn((begin, end), installed)
            installed[begin, end] = callback

        snapshot = cold.install_passive_probes(add, token, lambda: hart)
        self.assertEqual(len(installed), 22)
        self.assertIn((2214955028, 2214955028), installed)  # Original outer C probe.
        # These are callback notifications only; the vm objects have no CPU methods.
        public = installed[0x84004B96, 0x84004B96]
        public(object(), 0x84004B96, 2, None)
        public(object(), 0x84004B96, 2, None)
        hart = 7
        installed[0x84058C00, 0x84058FFF](object(), 0x84058FFE, 2, None)
        result = snapshot()
        self.assertEqual(result["observed_sites"]["id_return_public"], 2)
        self.assertEqual(result["site_counts_per_hart"]["7"]["id_return_public"], 0)
        self.assertEqual(result["first_site_per_hart"], [[2, "id_return_public", 0x84004B96],
                                                        [7, "id_return_window", 0x84058FFE]])
        result["site_counts_per_hart"]["7"]["id_return_window"] = 99
        self.assertEqual(snapshot()["site_counts_per_hart"]["7"]["id_return_window"], 1)


if __name__ == "__main__":
    unittest.main()
