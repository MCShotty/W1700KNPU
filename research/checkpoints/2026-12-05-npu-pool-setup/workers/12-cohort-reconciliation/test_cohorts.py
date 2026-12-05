"""Synthetic evidence documents only; these tests do not execute target code."""

from contextlib import contextmanager, redirect_stdout
from copy import deepcopy
import hashlib
import io
import json
import os
import struct
import unittest

import cohorts as m


def h(label):
    return hashlib.sha256(label.encode()).hexdigest()


def doc(obj):
    return m.Document.parse(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode())


@contextmanager
def changed(container, key, value):
    old = container[key]
    container[key] = value
    try:
        yield
    finally:
        container[key] = old


def image(code, runtime):
    return {"code": {"base": 0x84000000, "bytes": 1099244, "sha256": code},
            "runtime_data": {"base": 0x3e900000, "bytes": 25728, "sha256": runtime}}


def snapshot(pre):
    counts = {str(hart): dict.fromkeys(m.S26, 0) for hart in range(8)}
    counts["0"].update(hart_id_leaf=264, native_acquire=7, native_release=7)
    for hart in range(1, 8):
        counts[str(hart)]["hart_id_leaf"] = 195
    counts["2"].update(hart2_entry=1, worker=1, gate_core2_startup_site=1, gate_core2_startup=1)
    first = [[0, "hart_id_leaf"], [0, "native_acquire"], [0, "native_release"], [1, "hart_id_leaf"],
             [2, "hart_id_leaf"], [2, "hart2_entry"], [2, "worker"], [2, "gate_core2_startup_site"],
             [2, "gate_core2_startup"]] + [[hart, "hart_id_leaf"] for hart in range(3, 8)]
    return {"pre": pre, "allocated_id_count": 2048, "descriptor_count": 8192,
            "descriptor_events": h("descriptor stream"), "l2": h("l2"), "pop_port_trace": h("pop stream"),
            "terminal_pcs": {str(i): 2214884574 if i == 0 else 2214854834 for i in range(8)},
            "parked_samples": [{"admission": 0, "parked": [1] * 8} for _ in range(5)],
            "site_counts_per_hart": counts,
            "observed_sites": {k: sum(row[k] for row in counts.values()) for k in m.S26},
            "first_site_per_hart": [[hart, name, m.S26[name]] for hart, name in first],
            "gate": [{"label": s, "pc": 0x8400e330, "ra": 0x84000174, "sp": 2214731216}
                     for s in ("public", "gate_call", "gate")],
            "initializers": [{"role": s, "pc": 0x84019000, "ra": 0x84000174, "sp": 2214731184,
                              "returned": 0, "args": args} for s, args in (
                ("fill", [0x3e880000, 0, 262144]), ("anchors", []), ("strided", []),
                ("lookup", [0x3e810000, 1, 3]), ("lookup", [0x3e810000, 1, 4]), ("ids", []), ("rx", []))]}


GP = 0x3e902000
SP = 2214731200
ORIGIN = 0x84000170
BASE = {"small": 0x3e920000, "regular": 0x3e930000, "zero": 0x3e950000}
RESULT = {0x8a: BASE["small"], 0x12: BASE["regular"], 0x1d: 0x3e960000}
FIXED = {
    "secondary-pointer": (GP + 0x7e0, 0x84004eca), "secondary-consumer": (0x3e901ba4, 0x84004ee4),
    "secondary-producer": (GP + 0x7d8, 0x84004ee8), "regular-pointer": (GP + 0x7dc, 0x84004eee),
    "last-pointer": (0x3e901bc0, 0x84004f34), "regular-consumer": (0x3e901bb4, 0x84004f38),
    "regular-producer": (GP + 0x7ec, 0x84004f3c),
}
WORDS = [0x3e901b9c, 0x3e901ba0, 0x3e901ba8, 0x3e901bac, 0x3e901bb8, 0x3e901bbc, 0x3e901bc4, 0x3e901bc8]
VALUES = [28, 0, 29, 0, 19, 0, 20, 0]


def initializer(native):
    loops = {}
    for name, n, ra, rejoin, oldpc, newpc in (
        ("small", 16384, 0x84004eca, 0x84004ede, 2214612690, 2214957708),
        ("regular", 28672, 0x84004eee, 0x84004f02, 2214612726, 2214957708),
        ("zero", 28672, 0x84004f16, 0x84004f28, 2214612766, 2214957740),
    ):
        memory = bytes(2 * n) if name == "zero" else struct.pack(f"<{n}H", *range(n))
        loops[name] = {"halfwords": n, "contents": hashlib.sha256(memory).hexdigest(),
                       "ordered": h("synthetic W26 order " + name), "ra": ra, "rejoin": rejoin,
                       "sp": SP, "all_registers_matched": True, "store_pcs": [oldpc if native else newpc]}
    s, r, z = (["fill", name, v["halfwords"], v["ordered"]] for name, v in loops.items())
    desc = ["secondary-pop-selector", "secondary-pop-companion", "secondary-put-selector",
            "secondary-put-companion", "regular-pop-selector", "regular-pop-companion",
            "regular-put-selector", "regular-put-companion"]
    seq = [["store", k, 4, v] for k, v in zip(desc, VALUES)] + [
        ["getter", 138, 0x84004eca], ["store", "secondary-pointer", 4, "8a"], s,
        ["store", "secondary-consumer", 2, 0], ["store", "secondary-producer", 2, 0],
        ["getter", 18, 0x84004eee], ["store", "regular-pointer", 4, "12"], r,
        ["resident", 0x84004f0a, False], ["wait", 100, 0x84004f16], ["resident", 0x84004f16, True], z,
        ["getter", 29, 0x84004f2c], ["store", "last-pointer", 4, "1d"],
        ["store", "regular-consumer", 2, 0], ["store", "regular-producer", 2, 0],
    ]
    return {"loops": loops, "getters": [[138, 0x84004eca, SP], [18, 0x84004eee, SP], [29, 0x84004f2c, SP]],
            "public": [["entry", 0, 0x84004e76, ORIGIN], ["returned", 0, ORIGIN, 0]],
            "reinit_public_entries": 0, "pointer_publications_match": True, "wait_entries": 1,
            "rejoin_order": ["small", "regular", "zero"], "sequence": seq,
            "resident_reads": [[0x84004f0a, False], [0x84004f16, True]],
            "sources": [] if native else [{"loop": name, "count": count, "entry": entry, "link": link}
                for name, count, entry, link in (("small", 16384, 2214957700, 2214957132),
                                                 ("regular", 28672, 2214957700, 2214957292),
                                                 ("zero", 28672, 2214957728, 2214957460))]}


def pair_rows(parent_ref, candidate, *, direct_code, parent_data, previous, candidate_data):
    fail = {"checked_pair": False, "requests": 2, "copies": 0, "exposed": False, "published": False,
            "io_reads": 0, "io_writes": 0, "module_pins": 0, "random_calls": 0, "result": -22}

    def good(code, data, runtime):
        return {"checked_pair": True, "requests": 2, "copies": 2, "published": True, "exposed": True,
                "io_reads": 19, "io_writes": 14, "module_pins": 1, "random_calls": 1, "result": 0,
                "code": code, "copied": code, "data": data, "runtime_data": runtime}

    def bad(code, data):
        return fail | {"code": code, "data": data, "copied": h("untouched code"), "runtime_data": h("untouched data")}

    ccode = candidate["code"]["sha256"]
    pc, pd = parent_ref
    c = good(ccode, candidate_data, candidate["runtime_data"]["sha256"])
    rows = {"parent": good(pc, pd, h("loader reference runtime")), "candidate": c, "repeated": c.copy(),
            "mixed-code": bad(ccode, pd), "mixed-data": bad(pc, candidate_data),
            "corrupt-data-payload": bad(ccode, h("other payload"))}
    return {"physical": False, "production_selected": False,
            "build": {"parent": previous, "parent_code": direct_code, "parent_data": parent_data,
                      "code": ccode, "data": candidate_data},
            "loader": {"binary": h("loader"), "kernel_source": h("local source"), "production_selected": False,
                       "rows": rows},
            "mixed": {"new-code-parent-data": fail.copy(), "parent-code-new-data": fail.copy()}}


def history_objects():
    cold26 = image(h("W26 code"), h("W26 data"))
    cold27 = image(m.CODE27_SHA, h("W27 runtime"))
    base = snapshot(cold26)
    b26 = {"schema": "w26-pool-cold/v1", "scope": "two-loader-resets/normal-cold/pre-use-pool-initialization",
           "physical": False, "forced_ready": False, "observer_writes": False, "sites": m.S26,
           "pair": h("W26 pair"), "cohorts": {"parent": deepcopy(base), "child": base},
           "initializer": {"parent": initializer(True), "child": initializer(False)}}
    b26["cohorts"]["parent"]["pre"] = image(h("W26 parent code"), h("W26 parent data"))
    cap = {"reads": [{"count": 2048, "hart": 0, "pc": 2214948922, "value": 28672}],
           "samples": {"builder_entry": 28672, "builder_return": 28672, "parked": 28672, "published": 28672}}
    c26 = {"physical": False, "cell": 1049627584, "pair": b26["pair"],
           "cohorts": {"parent": deepcopy(cap), "child": cap}}
    visits = {k: int(k in ("caller-8400e3fc", "caller-8400cb0e")) for k in m.S27}
    first = [[3, "caller-8400e3fc", 0x8400e3fc, 0x84000a6c], [5, "caller-8400cb0e", 0x8400cb0e, 0x8400e800]]
    obs = {"allocated_ids": 2048, "descriptor_effects": 8192, "first": first, "visits": visits,
           "park": {"admission": 0, "parked": [1] * 8},
           "builder": doc(b26["initializer"]["child"]).sha256, "capacity": doc(cap).sha256,
           "inherited_cohort": doc({k: v for k, v in base.items() if k != "pre"}).sha256}
    w27 = {"schema": "w27-secondary-cold/v1", "scope": "two-fresh-checked-resets/passive-secondary-public-edges",
           "physical": False, "observer_writes": False, "sites": m.S27, "caller_evidence": h("caller evidence"),
           "cohorts": {"parent": deepcopy(obs) | {"pre": cold26}, "child": obs | {"pre": cold27}}}
    pair = pair_rows((h("older loader reference code"), h("older loader reference data")), cold27,
                     direct_code=cold26["code"]["sha256"], parent_data=h("W26 raw data"),
                     previous=b26["pair"], candidate_data=h("W27 raw data"))
    return b26, c26, w27, pair


def sealed(objects):
    b, c, w, p = objects
    bd, pd = doc(b), doc(p)
    return bd, doc(c | {"boot": bd.sha256}), doc(w | {"previous": bd.sha256, "pair": pd.sha256}), pd


def reg(ra, sp, a0=0xa5a5):
    x = [0] * 32
    x[1], x[2], x[3], x[10] = ra, sp, GP, a0
    return x


def abi(leaf):
    start = 0x84004ccc if leaf else 0x84004e76
    cuts = [0x84004d0c] if leaf else [0x84004ec6, 0x84004ece, 0x84004ede, 0x84004eec, 0x84004ef2,
                                    0x84004f02, 0x84004f28, 0x84004f44]
    f = {"entry": [0, start, reg(ORIGIN, SP + 16)], "resume": [0, ORIGIN, reg(ORIGIN, SP + 16)],
         "rejoins": [[cut, reg(ORIGIN, SP + 16 if leaf else SP)] for cut in cuts]}
    if not leaf:
        f["first_getter"] = reg(0x84004eca, SP, 138)
    return f


def bundle(ref):
    def recorded_store(side, native, address, width, val):
        return ["store", 0, native if side == "parent" else 0x8405b060, address, width, val]

    child = image(h("W28 code"), h("W28 runtime"))
    pair = pair_rows((ref.child_pre["code"]["sha256"], ref.child_data), child,
                     direct_code=ref.child_pre["code"]["sha256"], parent_data=ref.child_data,
                     previous=ref.pair_sha, candidate_data=h("W28 raw data"))
    cold, leaf = {}, {}
    for side, pre in (("parent", ref.child_pre), ("child", child)):
        fixture = [recorded_store(side, 0x84004cd0 + i * 2, a, 4, v)
                   for i, (a, v) in enumerate(zip(WORDS, VALUES))]
        leaf[side] = {"code": pre["code"]["sha256"], "abi": abi(True), "trace": fixture}
        trace = [recorded_store(side, 0x84004e7c + 2 * i, a, 4, v)
                 for i, (a, v) in enumerate(zip(WORDS, VALUES))]
        for mark in ref.builder["sequence"][8:]:
            tag, role, *tail = mark
            if tag == "fill":
                trace.extend(["store", 0, 2214957740 if role == "zero" else 2214957708,
                              BASE[role] + 2 * i, 2, 0 if role == "zero" else i] for i in range(tail[0]))
            elif tag == "store":
                width, val = tail
                address, native = FIXED[role]
                trace.append(recorded_store(side, native, address, width,
                             RESULT[int(val, 16)] if isinstance(val, str) else val))
            elif tag == "getter":
                trace.append(["getter", role, tail[0], SP, ORIGIN, RESULT[role]])
            else:
                trace.append(mark.copy())
        cold[side] = {"cohort": deepcopy(ref.cohort) | {"pre": pre}, "capacity": deepcopy(ref.capacity),
                      "initializer": deepcopy(ref.builder), "reach": {"visits": m.VISITS27.copy(),
                      "first": deepcopy(m.FIRST27), "standalone_entries": 0}, "abi": abi(False), "trace": trace}
    return m.Document({"schema": "w28-cohorts-observed/v1", "previous": ref.boot_sha, "physical": False,
                       "observer_writes": False, "forced_ready": False, "pair": pair, "cold": cold,
                       "fixture": {"scope": "private-idle-standalone", "physical": False, "cohorts": leaf}},
                      h("in-memory synthetic W28 fixture"))


class Historical(unittest.TestCase):
    def test_normalization_and_scope(self):
        ref = m.history(*sealed(history_objects()))
        self.assertNotIn("pre", ref.cohort)
        self.assertEqual(ref.cohort["observed_sites"]["worker"], 1)
        self.assertEqual(ref.capacity["reads"][0], {"count": 2048, "hart": 0, "pc": 2214948922, "value": 28672})
        self.assertEqual(ref.report["w26"]["pool_stores_from_summary"], 73743)
        self.assertEqual(ref.report["w26"]["descriptor_events"], 8192)
        self.assertEqual(ref.report["w26"]["parked_harts"], 8)
        w = ref.report["w27"]
        self.assertEqual(w["named_secondary_dispatch_hits"], 0)
        self.assertEqual(w["inherited_links"]["capacity"]["matched"], "W26-row/compact")
        self.assertNotEqual(w["loader"]["loader_reference_code"], w["cold_parent_code"])

    def test_recount_or_rehash_does_not_replace_full_cohort(self):
        for field in ("l2", "pop_port_trace", "descriptor_events"):
            with self.subTest(field=field):
                o = history_objects()
                o[0]["cohorts"]["parent"][field] = h("different")
                with self.assertRaisesRegex(m.Invalid, "full non-image cohort parity"):
                    m.history(*sealed(o))
        o = history_objects()
        for row in o[2]["cohorts"].values():
            row["inherited_cohort"] = h("same but not derived")
        with self.assertRaisesRegex(m.Invalid, "digest not reproduced"):
            m.history(*sealed(o))

    def test_passive_entry_is_not_an_allocator_read(self):
        o = history_objects()
        o[1]["cohorts"]["child"]["reads"][0]["hart"] = 2  # same value, PC and count
        with self.assertRaisesRegex(m.Invalid, "capacity"):
            m.history(*sealed(o))
        o = history_objects()
        o[0]["cohorts"]["child"]["site_counts_per_hart"]["2"]["outer_dispatch"] = 1
        with self.assertRaisesRegex(m.Invalid, "per-hart visits"):
            m.history(*sealed(o))

    def test_coverage_rae_and_parking(self):
        o = history_objects()
        row = o[2]["cohorts"]["child"]
        for key, value, diagnostic in (("first", [row["first"][0][:-1] + [0x8400e3fc], row["first"][1]], "original RA"),
                                       ("park", {"admission": 0, "parked": [1] * 7}, "effects/park"),
                                       ("visits", row["visits"] | {"edge-8400e680": 1}, "coverage/dispatch"),
                                       ("visits", {k: v for k, v in row["visits"].items() if k != "secondary_put"}, "coverage/dispatch")):
            with self.subTest(key=key, diagnostic=diagnostic), changed(row, key, value):
                with self.assertRaisesRegex(m.Invalid, diagnostic):
                    m.history(*sealed(o))

    def test_file_binding_and_strict_input(self):
        b, c, w, p = sealed(history_objects())
        with self.assertRaisesRegex(m.Invalid, "file links"):
            m.history(b, doc(c.obj | {"boot": h("another boot")}), w, p)
        with self.assertRaisesRegex(m.Invalid, "duplicate JSON key"):
            m.Document.parse(b'{"cell":1,"cell":2}')
        with self.assertRaises(m.Invalid):
            m.eq(True, 1, "bool is not a count")

    def test_loader_negative_controls(self):
        o = history_objects()
        rows = o[3]["loader"]["rows"]
        for row, key, value, diagnostic in (
            ("candidate", "copied", h("wrong copied code"), "copied code identity"),
            ("repeated", "runtime_data", h("repeat drift"), "repeated publication"),
            ("mixed-code", "data", rows["candidate"]["data"], "mixed inputs"),
            ("mixed-code", "published", True, "side effects"),
            ("mixed-data", "copies", 1, "side effects"),
            ("mixed-data", "io_reads", 1, "side effects"),
            ("corrupt-data-payload", "result", 0, "side effects"),
            ("corrupt-data-payload", "random_calls", 1, "side effects"),
            ("corrupt-data-payload", "runtime_data", h("unexpected snapshot"), "refusal snapshots"),
        ):
            with self.subTest(row=row, key=key), changed(rows[row], key, value):
                with self.assertRaisesRegex(m.Invalid, diagnostic):
                    m.history(*sealed(o))
        with changed(o[3], "production_selected", True):
            with self.assertRaisesRegex(m.Invalid, "non-production"):
                m.history(*sealed(o))

    @unittest.skipUnless(os.environ.get("W26_HERE") and os.environ.get("W27_HERE"), "local catalogue paths not set")
    def test_optional_actual_historical_entry(self):
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(m.main([]), 0)
        self.assertEqual(json.loads(out.getvalue())["w28"]["status"], "not supplied")


class RecordedW28(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ref = m.history(*sealed(history_objects()))
        cls.photo = bundle(cls.ref)
        cls.child = cls.photo.obj["cold"]["child"]
        cls.leaf = cls.photo.obj["fixture"]["cohorts"]["child"]

    def refuse(self, where):
        with self.assertRaisesRegex(m.Invalid, where):
            m.w28(self.photo, self.ref)

    def test_observed_counts_and_scopes(self):
        r = m.w28(self.photo, self.ref)
        self.assertEqual(r["cold"]["child"]["observed_pool_data_stores"], 73743)
        self.assertEqual(sum(v["stores"] for v in r["cold"]["child"]["fills"].values()), 73728)
        self.assertEqual(r["cold_standalone_entries"], 0)
        self.assertEqual(r["standalone_private_fixture"], {"stores_per_side": 8, "original_ra_resumption": True})
        self.assertEqual(len(r["loader"]["rejected_without_side_effects"]), 3)

    def test_cannot_use_a_count_instead_of_observed_stores(self):
        with changed(self.child, "trace", self.child["trace"][:-1]):
            self.refuse("trace: length/type")

    def test_preserved_totals_do_not_prove_order_or_contents(self):
        t = self.child["trace"]
        with changed(t, 0, t[1]), changed(t, 1, t[0]):
            self.refuse("fixed-store cell/width/value")
        a, b = t[10:12]  # first two halfwords: same contents and count after reordering
        with changed(t, 10, b), changed(t, 11, a):
            self.refuse("ordered fills")
        with changed(t[10], 5, 0xbeef):
            self.refuse("contents SHA-256")

    def test_pointer_and_saved_frame_are_not_inferred_from_final_memory(self):
        with changed(self.child["trace"][9], 5, 0x3e960000):
            self.refuse("fixed-store cell/width/value")
        with changed(self.child["trace"][8], 4, 0x84004eca):
            self.refuse("observed getter/frame")
        with changed(self.child["abi"]["first_getter"], 2, SP + 16):
            self.refuse("installed getter ABI")

    def test_fixture_does_not_supply_cold_reach_or_resumption(self):
        with changed(self.child["reach"], "standalone_entries", 1):
            self.refuse("passive caller/edge/standalone reach")
        with changed(self.leaf["abi"]["resume"], 1, 0x8405b060):
            self.refuse("original-RA resumption")  # parked inside helper
        with changed(self.leaf["abi"]["resume"], 1, 0x84004d0c):
            self.refuse("original-RA resumption")  # at ret, not yet returned
        with changed(self.leaf["abi"]["rejoins"][0][1], 10, 0):
            self.refuse("void a0 preserved")
        with changed(self.child["abi"]["rejoins"][-1][1], 31, 42):
            self.refuse("architectural register parity")

    def test_inheritance_is_not_reduced_to_equal_totals(self):
        with changed(self.child["cohort"], "descriptor_events", h("different ordered events")):
            self.refuse("full cohort inheritance")
        with changed(self.child["initializer"]["loops"]["small"], "ordered", h("different loop summary")):
            self.refuse("ordered digest labels")
        with changed(self.child["capacity"]["samples"], "parked", 2048):
            self.refuse("capacity inheritance")


if __name__ == "__main__":
    unittest.main()
