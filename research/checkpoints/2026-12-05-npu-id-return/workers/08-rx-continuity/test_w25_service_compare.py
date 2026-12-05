"""Synthetic receipt tests only. No guest runs, devices, or project imports."""

from copy import deepcopy
from hashlib import sha256
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import w25_service_compare as c


def digest(s):
    return sha256(s.encode()).hexdigest()


def as_json(v):
    return (json.dumps(v, sort_keys=True) + "\n").encode()


def chain(link, sp, return_pc):
    abi = [sp, *range(12)]
    return dict(call=list(link), call_rd=1, entry_ra=link[-1],
                leave=[return_pc, 2, link[-1], 0], before=abi, after=abi[:])


def rows(name, schedule, image, legacy):
    ring, band, start, bstart, ready, budget, free, pattern, diag = schedule
    initial = [29, 29]
    initial[band] = bstart
    cur = initial[:]
    limit = min(128, budget) if budget else 2**32
    attempted = min(ready, limit)
    n, refused, consumed, credits = 0, 0, 0, 0
    pubs, indices, calls = [], [], []
    selected = 0
    # Per-slot reference fixture, rather than the comparator's batch-slice model.
    for i in range(attempted):
        calls.append(("pop", 0))
        consumed += 1
        if free == n:
            refused = 1
        else:
            selected = pattern[i % len(pattern)] if pattern else band
            cur[selected] = (cur[selected] + 1) % (512 if selected == 0 else 1024)
            n += 1
            credits += 1
            calls.append(("forward", 0))
        full = (i + 1) % 8 == 0
        if full or refused or i + 1 == attempted:
            indices.append([531958024 + 16 * ring, (start + i) % 1024])
            if full or credits:
                pubs.append([selected, credits])
                indices.append([[1201668104, 1201672200][selected], cur[selected]])
                calls.append(("publish", int(not full)))
            credits = 0
        if refused:
            break
    delay = list(reversed(range(150))) if diag == 1 and ready < limit and n == ready else []
    if delay:
        calls.append(("empty-delay", 0))
    common = dict(ring=ring, budget=budget, ready=ready, free=free, accepted=n,
                  refused=refused, returned=int(consumed > 0), band_start=initial, band_end=cur,
                  publications=pubs, indices=indices, software_cursor=(start + consumed) % 1024,
                  ordered=digest("test ordered " + name), event_count=8 + 13 * consumed + len(pubs),
                  state={region: digest(f"test memory {name} {region}") for region in c.REGIONS},
                  empty_delay_stores=len(delay), independent_complete_store_oracle=legacy)
    links, profiles = {}, {}
    for side in ("parent", "child"):
        links[side] = [(kind, pc, c.HELPERS[kind][0], pc + 4)
                       for kind, i in calls for pc in [c.SITES[side][kind][i]]]
        profiles[side] = {"caller": {"2": 0, "4": 2},
                          "outer": {"2": 5, "4": 40 if side == "child" else 50}}
        for kind, _ in calls:
            count = profiles[side].setdefault(kind, {"2": 0, "4": 0})
            count["2"] += 2
            count["4"] += 3
    profiles["child"]["selector"] = {"2": 0, "4": 4}
    old = dict(common, entries={"parent": [0x84009DA4], "child": [0x84009DA4, 0x84058800, 0x84058814]},
               calls={k: list(map(list, sorted(set(v)))) for k, v in links.items()}, profile=profiles,
               stack_output={"parent": 1178615227 if n else None, "child": 1178615243 if n else None})
    start_pc, outer_sp = 0x45001000, (1178615243 & ~15) + 64
    outer = chain(("outer", start_pc + 4, 0x84009DA4, start_pc + 8), outer_sp, 0x84058824)
    trace = dict(all_instructions_checked=True, put_entry_hits=0, start_pc=start_pc, outer=outer,
                 selector_edges=[[0x84009DA4, 0x84058800, 0, start_pc + 8],
                                 [0x84058808, 0x84058814, 0, start_pc + 8]],
                 helpers=[chain(v, outer_sp - 64, v[2] + 2) for v in links["child"]], delay_values=delay)
    fresh = dict(common, image=image, entries=old["entries"]["child"], profile=profiles["child"],
                 stack_output=old["stack_output"]["child"], trace=trace,
                 fixture=dict(rx_start=start, band=band, pattern=pattern, diag_flag=diag,
                              pool_capacity=256, pool_before=230, pool_after=(230 + n) % 256))
    # Decouple the two documents for one-sided mutations.
    return deepcopy(old), deepcopy(fresh)


def documents():
    build = dict(parent_code=c.W24_CODE, parent_data=c.W24_DATA, code=digest("test W25 code"),
                 data=digest("test W25 data"), externals={"native_put_id": 0x84004B96})
    load = {}
    for side, prefix in (("parent", "parent_"), ("candidate", "")):
        load[side] = dict(checked_pair=True, published=True, exposed=True, result=0,
                          code=build[prefix + "code"], copied=build[prefix + "code"],
                          data=build[prefix + "data"], runtime_data=digest("test loaded data " + side))
    pair = dict(build=build, loader=dict(rows=load, production_selected=False),
                physical=False, production_selected=False)
    image = {k: load["candidate"][k] for k in ("code", "runtime_data")}
    older, fresh = {}, {}
    # Two test-only names stand in for legacy cases not transcribed in this proposal.
    legacy = sorted(c.KNOWN_LEGACY | {"test-only-legacy-a", "test-only-legacy-b"})
    for i, name in enumerate(legacy):
        free, ready = (0, 1) if i % 3 == 0 else (15, 11)
        older[name], fresh[name] = rows(name, (i % 2, 0, 1019, 510, ready, 13, free, [], 0), image, True)
    for name, schedule in c.ADDED_SCENES.items():
        older[name], fresh[name] = rows(name, schedule, image, False)
    old = dict(deepcopy(c.HEADER), pair=c.W24_PAIR, parent=c.W24_PARENT_CODE, child=c.W24_CODE, cases=older)
    new = dict(deepcopy(c.HEADER), schema=c.SCHEMA, parent=c.W24_CODE, child=build["code"],
               scope=dict(c.SCOPE), cases=fresh)
    return pair, old, new


class CompareTests(unittest.TestCase):
    def setUp(self):
        self.pair, self.old, self.new = documents()
        self.case = self.new["cases"]["mixed-refusal-eighth"]

    def files(self):
        pair, old = as_json(self.pair), as_json(self.old)
        new = dict(self.new, pair=sha256(pair).hexdigest(), w24_service=sha256(old).hexdigest())
        return pair, old, as_json(new)

    def check(self):
        return c.compare(*self.files())

    def reject(self, pattern):
        with self.assertRaisesRegex(c.Reject, pattern):
            self.check()

    def test_full_matrix_and_put_symbol_not_observation(self):
        report = self.check()
        self.assertEqual(report["matched_cases"], 29)
        self.assertEqual(report["legacy_complete_store_oracle_cases"], 15)
        self.assertEqual(report["public_entries"], [0x84009DA4, 0x84058800, 0x84058814])
        self.assertEqual(report["observed_put_entries"], {"w24_parent": 0, "w24_child": 0, "w25_child": 0})
        self.assertNotEqual(report["w24_code"], report["w25_code"])
        self.assertEqual(self.case["publications"], [[0, 7]])
        self.assertEqual(self.case["indices"], [[531958040, 3], [1201668104, 2]])
        shared = self.new["cases"]
        self.assertEqual([shared[k]["accepted"] for k in
                          ("boundary-127", "boundary-128", "boundary-129", "unsigned-high-cap", "zero-over-cap")],
                         [127, 128, 128, 128, 131])
        self.assertEqual(shared["mixed-refusal-after-batch"]["indices"],
                         [[531958024, 0], [1201668104, 33], [531958024, 1]])
        self.assertEqual(shared["delay-after-tail"]["trace"]["delay_values"], list(range(149, -1, -1)))
        self.assertEqual(shared["diag-non-one"]["trace"]["delay_values"], [])

    def test_reject_w24_against_itself(self):
        pair, old, _ = self.files()
        with self.assertRaisesRegex(c.Reject, "W24 to itself"):
            c.compare(pair, old, old)
        # Relabel and rebind every identity field, not just the receipt header.
        self.pair["build"]["code"] = c.W24_CODE
        self.pair["loader"]["rows"]["candidate"].update(code=c.W24_CODE, copied=c.W24_CODE)
        self.new["child"] = c.W24_CODE
        for row in self.new["cases"].values():
            row["image"]["code"] = c.W24_CODE
        self.reject("reuses a W24 image")

    def test_wrong_parent_or_copied_image(self):
        self.pair["build"]["parent_data"] = digest("mistaken data identity")
        self.reject(r"pair\.build\.parent_data")
        self.pair["build"]["parent_data"] = c.W24_DATA
        self.pair["loader"]["rows"]["candidate"]["copied"] = c.W24_CODE
        self.reject(r"candidate\.copied")

    def test_stale_run_image(self):
        self.case["image"]["code"] = c.W24_CODE
        self.reject(r"image\.code")

    def test_exact_file_binding_and_independent_pin(self):
        pair, old, new = self.files()
        c.compare(pair, old, new, expected_pair_sha256=sha256(pair).hexdigest(),
                  expected_w24_sha256=sha256(old).hexdigest())
        with self.assertRaisesRegex(c.Reject, r"W25\.pair"):
            c.compare(b" " + pair, old, new)
        with self.assertRaisesRegex(c.Reject, "W24 SERVICE SHA-256"):
            c.compare(pair, old, new, expected_w24_sha256=digest("not the archive"))

    def test_missing_row_and_incomplete_baseline(self):
        self.new["cases"].pop("boundary-127")
        self.reject(r"W25\.cases.*boundary-127")
        self.old["cases"].pop("boundary-127")
        self.reject("full archived 29-case matrix")

    def test_whole_memory_and_ordered_digest_and_count(self):
        for key, value, path in (("state", {"ram": self.case["state"]["ram"]}, r"state"),
                                 ("ordered", digest("different order"), r"\.ordered"),
                                 ("event_count", self.case["event_count"] + 1, r"\.event_count")):
            with self.subTest(key=key):
                original = self.case[key]
                self.case[key] = value
                self.reject(path)
                self.case[key] = original
        self.case["state"]["locks"] = digest("changed full locks region")
        self.reject(r"state\.locks")

    def test_independent_even_if_summaries_match(self):
        for name, key, mistaken in (("unsigned-high-cap", "accepted", 131), ("zero-over-cap", "accepted", 128),
                                    ("mixed-refusal-eighth", "refused", 0), ("mixed-eight", "publications", [[1, 8]]),
                                    ("one-r0", "independent_complete_store_oracle", False)):
            with self.subTest(name=name):
                a, b = self.old["cases"][name], self.new["cases"][name]
                original = deepcopy(a[key])
                a[key] = b[key] = mistaken
                self.reject(r"\." + key)
                a[key] = b[key] = original

    def test_index_order_pool_and_delay(self):
        self.case["indices"].reverse()
        self.reject(r"\.indices\[")
        self.case["indices"].reverse()
        self.case["fixture"]["pool_after"] += 1
        self.reject(r"fixture\.pool_after")
        self.case["fixture"]["pool_after"] -= 1
        self.new["cases"]["delay-empty"]["trace"]["delay_values"].reverse()
        self.reject(r"trace\.delay_values")

    def test_entry_profile_and_private_stack(self):
        self.case["entries"][0] += 4
        self.reject(r"\.entries\[")
        self.case["entries"][0] -= 4
        self.case["profile"]["outer"]["2"] += 1
        self.reject(r"\.profile\.outer")
        self.case["profile"]["outer"]["2"] -= 1
        self.case["stack_output"] += 1
        self.reject(r"\.stack_output")

    def test_bad_return_link_and_abi(self):
        h = self.case["trace"]["helpers"][0]
        h["leave"][2] += 4
        self.reject(r"leave target/rd")
        h["leave"][2] -= 4
        h["after"][1] += 1
        self.reject(r"\.after\[")
        h["after"][1] -= 1
        self.case["trace"]["outer"]["entry_ra"] = 0
        self.reject(r"outer\.entry_ra")

    def test_wrong_caller_or_selector_link(self):
        self.case["trace"]["start_pc"] = c.BODY
        self.reject("two-instruction ordinary caller")
        self.case["trace"]["start_pc"] = self.case["trace"]["outer"]["call"][1] - 4
        self.case["trace"]["selector_edges"][1][2] = 1
        self.reject(r"selector_edges\[1\] target/rd/ra")

    def test_unique_sites_alone_do_not_prove_full_trace(self):
        self.case["trace"]["helpers"].append(deepcopy(self.case["trace"]["helpers"][0]))
        self.reject(r"\.helper_counts")

    def test_reject_put_claim_from_static_site(self):
        observed = self.case["trace"]
        observed["put_entry_hits"] = 1  # e.g. incorrectly derived from externals/disassembly
        self.reject("static call site cannot count")
        observed["put_entry_hits"] = 0
        old_helper = observed["helpers"][0]
        spoof = deepcopy(old_helper)
        spoof["call"][2] = 0x84004B96  # even under a permitted role name
        observed["helpers"][0] = spoof
        self.reject("static site is not an observed chain")
        observed["helpers"][0] = old_helper
        observed["helpers"].append({"call": ["put", c.BODY + 4, c.PUT, c.BODY + 8]})
        self.reject("helpers.*missing keys")

    def test_reject_put_claim_in_prior_matrix(self):
        original = self.old["cases"]["mixed-refusal-eighth"]["calls"]["parent"][0]
        original[2] = 0x84004B96
        self.reject(r"W24.*\.calls\.parent.*static site")

    def test_strict_types_and_scope(self):
        self.case["refused"] = True
        self.reject(r"\.refused.*integer|\.refused.*int")
        self.case["refused"] = 1
        self.case["trace"]["put_entry_hits"] = False
        self.reject("must observe zero put entries")
        self.case["trace"]["put_entry_hits"] = 0
        self.new["scope"]["pending_device_buffer_reclaim"] = True
        self.reject(r"\.scope\.pending_device_buffer_reclaim")

    def test_duplicate_json_key(self):
        pair, old, new = self.files()
        with self.assertRaisesRegex(c.Reject, "duplicate JSON key 'schema'"):
            c.compare(pair, old, b'{"schema":"not the schema",' + new[1:])

    def test_cli_exit_codes_without_device(self):
        with TemporaryDirectory() as tmp:
            paths = [Path(tmp) / name for name in ("pair.json", "old.json", "new.json")]
            for p, data in zip(paths, self.files()):
                p.write_bytes(data)
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(c.main(list(map(str, paths))), 0)
                self.assertEqual(c.main(list(map(str, (paths[0], paths[1], paths[1])))), 1)
            self.assertEqual(json.loads(out.getvalue())["matched_cases"], 29)
            self.assertIn("reject: W25:", err.getvalue())


if __name__ == "__main__":
    unittest.main()
