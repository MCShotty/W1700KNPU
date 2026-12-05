"""Synthetic checkpoint and point-observation tests. No firmware execution."""

import contextlib
import copy
import hashlib
import io
import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import cold


def sha(data):
    return hashlib.sha256(data).hexdigest()


def label(text):
    return sha(text.encode("ascii"))


def write_json(path, obj):
    raw = (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8")
    path.write_bytes(raw)
    return sha(raw)


def put(code, pc, word, size=4):
    at = pc - cold.BASE
    code[at:at + size] = word.to_bytes(size, "little")


def put_fixture_jal(code, pc, dest, rd):
    # Encode only synthetic bytes for the six known interface sites in this test.
    delta = dest - pc
    assert -(1 << 20) <= delta < 1 << 20 and delta % 2 == 0
    word = (0x6F | rd << 7 | (delta & 0xFF000) | ((delta & 0x800) << 9)
            | ((delta & 0x7FE) << 20) | ((delta & 0x100000) << 11))
    put(code, pc, word)


def fixture_images():
    parent = bytearray(cold.CODE_BYTES)
    put(parent, cold.WAIT_SITE, 955719715)
    for w in cold.WRAPPERS:
        put_fixture_jal(parent, w.call, w.inner, 1)
    child = parent[:]
    routes = {}
    readers = {1: 0x8405C200, 4: 0x8405C204}
    for pc in readers.values():
        put(child, pc, 1, 2)
    for i, w in enumerate(cold.WRAPPERS):
        entry = 0x8405C000 + 16 * i
        routes[w.selector] = entry
        put(child, entry, 1, 2)
        if w.selector == 32:
            put(child, w.call - 2, 0x8522, 2)
            put_fixture_jal(child, w.call, entry, 1)
            put(child, entry + 4, 1, 2)  # nonzero synthetic tail-site bytes
        else:
            put_fixture_jal(child, w.entry, entry, 0)
    return parent, child, routes, readers


def gprs(ra, sp):
    values = [0] * 32
    values[1:3] = [ra, sp]
    return values


def checkpoint(parent_sha):
    stages, vectors, phase_summary = {}, {}, {}
    changed = {"boot": [2, 10, 14, 15], "small_ptr": [], "small_clear": [],
               "regular_ptr": [], "finish": [15]}
    for i, (name, differences) in enumerate(changed.items()):
        before = gprs(0x84000170 + 2 * i, 0x84022000)
        after = before[:]
        for reg in differences:
            after[reg] += 16
        vectors[name] = {"before": before, "after": after}
        # Test digests are deliberately synthetic; not the W28 collector's recipe.
        stages[name] = {side: {"gpr": sha(struct.pack("<32I", *v)), "ra": v[1], "sp": v[2]}
                        for side, v in vectors[name].items()}
        phase_summary[name] = {side: stages[name][side]["gpr"] for side in ("before", "after")}
        phase_summary[name]["changed"] = differences
    fixed = [["store", name, width, value] for name, width, value in (
        ("secondary-pop-selector", 4, 28), ("secondary-pop-companion", 4, 0),
        ("secondary-put-selector", 4, 29), ("secondary-put-companion", 4, 0),
        ("regular-pop-selector", 4, 19), ("regular-pop-companion", 4, 0),
        ("regular-put-selector", 4, 20), ("regular-put-companion", 4, 0),
        ("secondary-pointer", 4, "8a"), ("secondary-consumer", 2, 0),
        ("secondary-producer", 2, 0), ("regular-pointer", 4, "12"),
        ("last-pointer", 4, "1d"), ("regular-consumer", 2, 0), ("regular-producer", 2, 0))]
    fills = [["fill", name, count, label(name + " ordered")]
             for name, count in (("small", 16384), ("regular", 28672), ("zero", 28672))]
    phase = {"stages": stages, "standalone": 0,
             "calls": [["boot", "descriptors", 2214966200, 2214965496]],
             "stores": [{"phase": name, "cell": 0x3E901000 + 4 * i, "pc": 0x8405B000 + 4 * i,
                         "instruction": 0x23, "width": width, "value": val}
                        for i, (_, name, width, val) in enumerate(fixed)]}
    cohort = {
        "pre": {"code": {"base": 0x84000000, "bytes": 1099244, "sha256": parent_sha},
                "runtime_data": {"base": 1049624576, "bytes": 25728, "sha256": label("data")}},
        "initializer": {
            "sequence": fixed[:9] + fills[:1] + fixed[9:12] + fills[1:] + fixed[12:],
            "loops": {name: {"halfwords": count, "ordered": digest, "contents": label(name),
                             "all_registers_matched": True, "store_pcs": [2214957708]}
                      for _, name, count, digest in fills},
            "public": [["entry", 0, 2214612598, 2214592880], ["returned", 0, 2214592880, 0]],
            "rejoin_order": ["small", "regular", "zero"], "reinit_public_entries": 0,
            "pointer_publications_match": True, "wait_entries": 1},
        "limit": {"reads": [{"count": 2048, "hart": 0, "pc": 2214948922, "value": 28672}],
                  "samples": {p: 28672 for p in ("published", "builder_entry", "builder_return", "parked")}},
        "allocated_ids": 2048, "descriptor_effects": 8192, "builder": label("builder"),
        "capacity": label("capacity"), "inherited": label("prior observation windows"),
        "park": {"admission": 0, "parked": [1] * 8},
        "terminal_pcs": {str(i): 2214854834 if i else 2214884574 for i in range(8)},
        "secondary_visits": {"caller-8400cb0e": 1, "secondary_C": 0},
    }
    workers = {str(h): {"hart": h, "terminal_pc": 2214854834,
                        "owner_stream": label(f"worker stream {h}"), "before_first_park_blocks": 5,
                        "outgoing": [{"first_ordinal": 23 if h == 3 else 20, "link_visits": 0}],
                        "original_link_visits": [], "park_visits": 1,
                        "park_link_visits": [[2214878020, 2214878020, 2214780112]],
                        "pending": None, "registration_observed": False} for h in (3, 5)}
    ptr = "dc37ea2681293c2e9781da8029a9c2777c59f29f8028d48d5a2244ba26c66853"
    events = [["published", "zero"], ["guest-store", 0, 2214592662, "zero"],
              ["builder-read", 0, 2214612746, "zero"], ["guest-store", 0, 2214650656, ptr],
              ["native-wait", 0, 2214609418, 100], ["builder-read", 0, 2214612758, ptr]]
    prior_cohort = copy.deepcopy(cohort)
    prior_cohort["pre"]["code"]["sha256"] = label("older, not the direct parent")
    prior_cohort["pre"]["runtime_data"]["sha256"] = label("older data")
    earlier_phase = copy.deepcopy(phase)
    earlier_phase["calls"] = []
    pair, capture = label("pair"), label("capture")
    boot = {"cohorts": {"parent": prior_cohort, "child": cohort},
            "phases": {"parent": earlier_phase, "child": phase},
            "resident": {"parent": events, "child": events},
            "workers": {"parent": workers, "child": workers}, "pair": pair,
            "previous": label("previous"), "register_capture": capture,
            "schema": "w28-pool-setup/v1", "scope": "cold-pool-setup/actual-registers-and-worker-progress",
            "observer_writes": False, "physical": False}
    phases = {"capture": capture, "cohorts": {"parent": phase_summary, "child": phase_summary},
              "cold_joins_per_image": 5, "fixed_stores_per_cold": 15, "physical": False,
              "leaf": "3cebb2edfc478aa7874d146d2fafd7e54e7de2a01c16d3e82287cc3e8b1c1fe8",
              "registers_per_vector": 32, "standalone_joins_per_image": 6, "vectors_per_image": 10}
    wait = {"pair": pair, "cell": 1049642652, "events": events, "physical": False,
            "linked_words": dict.fromkeys(("parent", "child", "selected"), 955719715),
            "pointer_hash": ptr, "wait_argument": 100, "writer_before_delay": True,
            "writer_function": 2214650638, "writer_site": 2214650656,
            "scope": "CPU observation at a known bootstrap callback store. No physical mapping, "
                     "hardware signal, or device completion is inferred."}
    return boot, phases, wait, vectors


def wrapper_windows(child, routes, readers):
    windows = []
    for i, w in enumerate(cold.WRAPPERS):
        tx = w.selector == 32
        caller, sp = 0x84001000 + i * 4, 0x84023000
        link = w.call + 4
        events = [["entry", w.entry, gprs(caller, sp)]]
        if tx:
            events.extend([["diagnostic-call", 0x8400FBA0, gprs(caller, sp - 16)],
                           ["diagnostic-return", 0x8400FBA4, gprs(0x8400FBA4, sp - 16)]])
        value = 224 + i if w.width == 1 else 0xFE000000 + i
        route = routes[w.selector]
        if child:
            events.extend([["route", w.call if tx else w.entry, route, int(tx)],
                           ["c-read", readers[w.width], 8, w.width, value, 1, 0, 0]])
        else:
            events.append(["load", 8, w.width, value])
        state = gprs(caller, sp - 16)
        state[10] = value
        if not tx:
            events.append(["rejoin", w.entry + 4, state[:]])
        events.append(["tail", route + 4, w.inner, 0] if child and tx else ["call", w.call, w.inner, 1])
        state[1] = link
        events.extend([["inner", w.inner, state], ["native-return", link, gprs(link, sp - 16)],
                       ["wrapper-return", caller, gprs(caller, sp)]])
        windows.append({"selector": w.selector, "hart": 0, "snapshot_sha256": label(f"snapshot {i}"),
                        "bytes": 12, "success": True, "events": events})
    return windows


class ColdVerifier(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.parent_path = self.root / "parent.fixture"
        self.child_path = self.root / "child.fixture"
        self.report_path = self.root / "observation.json"
        parent, self.child, routes, readers = fixture_images()
        self.parent_path.write_bytes(parent)
        self.child_path.write_bytes(self.child)
        self.boot, self.phases, self.wait, vectors = checkpoint(sha(parent))
        self.boot_sha = write_json(self.root / "BOOT.json", self.boot)
        write_json(self.root / "PHASES.json", {**self.phases, "boot": self.boot_sha})
        write_json(self.root / "WAIT.json", {**self.wait, "boot": self.boot_sha})
        for field, value in [("BOOT_SHA", self.boot_sha), ("W28_CODE_SHA", sha(parent))]:
            p = patch.object(cold, field, value)
            p.start()
            self.addCleanup(p.stop)
        self.report = {"schema": "w29-cold-evidence/v1", "boundary": "module-capture-replay",
                       "w28_boot": self.boot_sha, "physical": False, "observer_writes": False,
                       "branch_overrides": False, "runs": {}}
        for role, code in (("parent", parent), ("child", self.child)):
            r = {key: copy.deepcopy(self.boot[source]["child"]) for key, source in
                 [("cohort", "cohorts"), ("phases", "phases"), ("workers", "workers")]}
            r["cohort"]["pre"]["code"]["sha256"] = sha(code)
            r["wait"] = {key: copy.deepcopy(self.wait[key]) for key in
                         ("cell", "events", "pointer_hash", "wait_argument", "writer_before_delay",
                          "writer_function", "writer_site")}
            r["wait"]["linked_word"] = 955719715
            r["phase_vectors"] = copy.deepcopy(vectors)
            r["other_island_visits"] = 0
            r["bootstrap"] = wrapper_windows(role == "child", routes, readers)
            self.report["runs"][role] = r

    def check(self, report):
        write_json(self.report_path, report)
        return cold.verify(self.root, self.parent_path, self.child_path, self.report_path)

    def reject(self, path, replacement, message):
        report = copy.deepcopy(self.report)
        node = report
        for part in path[:-1]:
            node = node[part]
        node[path[-1]] = replacement
        with self.assertRaisesRegex(cold.VerificationError, message):
            self.check(report)

    def test_full_pair_new_helpers_and_code_fingerprint(self):
        result = self.check(self.report)
        self.assertEqual(result["result"], "compatible-evidence")
        self.assertEqual(result["reported_boundary"], "module-capture-replay")
        self.assertEqual(result["w28_boot_sha256"], self.boot_sha)
        self.assertEqual(result["w29_observations_sha256"], sha(self.report_path.read_bytes()))
        self.assertEqual(result["code_sha256"], {"parent": sha(self.parent_path.read_bytes()),
                                                 "child": sha(self.child)})
        self.assertNotEqual(result["code_sha256"]["parent"], result["code_sha256"]["child"])
        self.assertEqual(result["coverage_per_run"], dict(ordered_pool_data_stores=73743,
                         cold_gpr_joins=5, regular_ids=2048, limit_reads=2048,
                         descriptor_effects=8192, parked_contexts=8))

    def test_cold_content_not_just_final_state_or_counts(self):
        cases = [
            (("child", "cohort", "initializer", "loops", "regular", "ordered"), label("reordered"), "ordered"),
            (("child", "cohort", "initializer", "public", 1, 2), 2214592882, "public"),
            (("child", "cohort", "inherited"), label("changed prior return"), "inherited"),
            (("child", "cohort", "builder"), label("reordered effects"), "builder"),
            (("child", "cohort", "capacity"), label("capacity changed"), "capacity"),
            (("parent", "cohort", "allocated_ids"), 2047, "allocated_ids"),
            (("child", "cohort", "descriptor_effects"), 8191, "descriptor_effects"),
            (("child", "cohort", "limit", "reads", 0, "count"), 2047, "limit.reads"),
            (("child", "cohort", "limit", "reads", 0, "pc"), 2214948924, "limit.reads"),
            (("child", "cohort", "park", "parked", 6), True, "parked"),
            (("child", "cohort", "park", "parked", 6), 0, "parked"),
            (("child", "workers", "3", "park_link_visits", 0, 2), 2214780116, "park_link_visits"),
            (("child", "workers", "5", "outgoing", 0, "first_ordinal"), 21, "first_ordinal"),
            (("child", "workers", "5", "original_link_visits"), [2214644546], "original_link_visits"),
        ]
        for path, value, message in cases:
            with self.subTest(path=path):
                self.reject(("runs",) + path, value, message)
        stores = self.report["runs"]["child"]["phases"]["stores"]
        self.reject(("runs", "child", "phases", "stores"), stores[1::-1] + stores[2:], "phases.stores")

    def test_cold_gprs_and_no_new_calls_in_old_phase_table(self):
        prefix = ("runs", "child")
        self.reject(prefix + ("phases", "stages", "finish", "before", "gpr"), label("regressed"), "gpr")
        self.reject(prefix + ("phase_vectors", "boot", "after"), [0] * 31, "32 registers")
        changed = copy.deepcopy(self.report["runs"]["child"]["phase_vectors"]["small_ptr"])
        changed["before"][31] = changed["after"][31] = 17  # same changed-register set, not same vectors
        self.reject(prefix + ("phase_vectors", "small_ptr"), changed, "paired_cold_gprs")
        calls = self.report["runs"]["child"]["phases"]["calls"]
        self.reject(prefix + ("phases", "calls"), calls + [["boot", "new", 0x8405C000, 0]], "phases.calls")

    def test_wait_order_and_reference_links(self):
        events = copy.deepcopy(self.wait["events"])
        events[3], events[4] = events[4], events[3]
        self.reject(("runs", "child", "wait", "events"), events, "wait.events")
        self.reject(("runs", "child", "wait", "linked_word"), 0, "wait.linked_word")
        bad = copy.deepcopy(self.phases)
        bad["cohorts"]["parent"]["boot"]["after"] = label("stale phase capture")
        write_json(self.root / "PHASES.json", {**bad, "boot": self.boot_sha})
        with self.assertRaisesRegex(cold.VerificationError, "W28.PHASES"):
            self.check(self.report)
        write_json(self.root / "PHASES.json", {**self.phases, "boot": self.boot_sha})
        write_json(self.root / "WAIT.json", {**self.wait, "boot": label("other BOOT")})
        with self.assertRaisesRegex(cold.VerificationError, "W28.WAIT.boot"):
            self.check(self.report)

    def test_absolute_boot_anchor_and_role_specific_image_identity(self):
        p, c = self.report["runs"]["parent"], self.report["runs"]["child"]
        self.reject(("runs", "parent", "cohort"), self.boot["cohorts"]["parent"], "pre.code.sha256")
        self.reject(("runs", "child", "cohort", "pre", "code", "sha256"),
                    p["cohort"]["pre"]["code"]["sha256"], "pre.code.sha256")
        self.reject(("runs", "child", "cohort", "pre", "runtime_data", "sha256"),
                    label("different initial data"), "runtime_data.sha256")
        self.reject(("runs", "child", "cohort", "pre", "code", "base"), 0, "pre.code.base")
        self.assertNotEqual(p["cohort"]["pre"]["code"], c["cohort"]["pre"]["code"])
        with (self.root / "BOOT.json").open("ab") as f:
            f.write(b"\n")
        with self.assertRaisesRegex(cold.VerificationError, "BOOT.json file SHA-256"):
            self.check(self.report)

    def test_code_changes_outside_exact_sites_and_wrong_tx_dispatch(self):
        bad = self.child[:]
        bad[0xFBA0] ^= 1  # unchanged diagnostic call within the public TXcheck span
        self.child_path.write_bytes(bad)
        self.report["runs"]["child"]["cohort"]["pre"]["code"]["sha256"] = sha(bad)
        with self.assertRaisesRegex(cold.VerificationError, "immutable interval"):
            self.check(self.report)
        bad = self.child[:]
        put_fixture_jal(bad, 0x8400FBA6, 0x8400E30E, 1)
        self.child_path.write_bytes(bad)
        self.report["runs"]["child"]["cohort"]["pre"]["code"]["sha256"] = sha(bad)
        with self.assertRaisesRegex(cold.VerificationError, "route target.*outside"):
            self.check(self.report)

    def test_narrow_helper_credit_does_not_hide_prior_returns(self):
        prefix = ("runs", "child", "bootstrap")
        windows = self.report["runs"]["child"]["bootstrap"]
        events = windows[1]["events"]
        self.reject(prefix + (1, "events"), events[:2] + events[3:], "event_order")
        self.reject(prefix + (1, "events", 2, 2, 20), 1, "paired_native_bootstrap")
        self.reject(prefix + (1, "events", 5), ["call", 0x8400FBA6, 0x8400E30E, 1], "event_order")
        self.reject(prefix + (1, "events", 5, 3), 1, "tail target/link register")
        self.reject(prefix + (1, "events", 6, 2, 1), 0x8400FBA6, "inner.ra")
        self.reject(prefix + (1, "events", 7, 2, 31), 34, "paired_native_bootstrap")
        self.reject(prefix + (0, "events", 3, 2, 2), 0x84023000, "paired_native_bootstrap")
        self.reject(prefix + (0, "events"), windows[0]["events"][:3] + windows[0]["events"][2:], "event_order")
        self.reject(prefix + (0, "events", 2, 6), 1, "c-read.effects")
        self.reject(prefix + (0, "events", 2, 4), 300, "8-bit integer")
        self.reject(prefix + (0, "snapshot_sha256"), label("different snapshot"), "paired_native_bootstrap")
        self.reject(("runs", "child", "other_island_visits"), 1, "other_island_visits")

    def test_missing_unscoped_and_ambiguous_input(self):
        self.reject(("branch_overrides",), True, "branch_overrides")
        self.reject(("physical",), True, "physical")
        self.reject(("observer_writes",), 0, "observer_writes")
        self.reject(("boundary",), "claimed-device-completion", "boundary")
        self.reject(("runs",), {"child": self.report["runs"]["child"]}, "W29.runs")
        self.report_path.write_text('{"physical":true,"physical":false}', encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = cold.main([str(self.report_path), "--w28", str(self.root), "--parent-code",
                                str(self.parent_path), "--child-code", str(self.child_path)])
        self.assertEqual(status, 1)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("invalid/ambiguous JSON", err.getvalue())


if __name__ == "__main__":
    unittest.main()
