"""Portable regressions for the checked NPU initializer, without private firmware snapshots."""
import hashlib
import json
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
Q = ROOT / "research/checkpoints/2026-12-05-npu-pool-init"
PARENT = Q.with_name("2026-12-05-npu-id-return")
FW = ROOT / "firmware/npu/pool-init"


def get(name, root=Q):
    return json.loads((root / (name + ".json")).read_bytes())


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class PoolInit(unittest.TestCase):
    def test_matched_pair_and_linked_code(self):
        pair = get("PAIR")
        b = pair["build"]
        self.assertFalse(pair["physical"] or pair["production_selected"])
        self.assertEqual(b["parent"], sha(PARENT / "PAIR.json"))
        self.assertEqual(b["parent_code"], get("PAIR", PARENT)["build"]["code"])
        self.assertEqual(b["code"], "633ffee99d979972924b0df35c8d41af48395c3f19cc79b1301bbed55740d91a")
        self.assertNotEqual(b["code"], b["parent_code"])
        for name, expected in b["source"].items():
            self.assertEqual(sha(FW / name), expected)
        self.assertEqual({k: v["bytes"] for k, v in b["sections"].items()},
                         {".pool_routes": 644, ".pool_text": 58, **{".hook_"+k: 4 for k in ("regular","small","zero","reset")}})
        self.assertEqual(b["different_code_bytes"], 670)
        self.assertEqual(len(set(b["redigested_refusals"])), 23)
        dis = get("LINKED")
        self.assertEqual(dis["elf"], b["elf"])
        self.assertEqual({k: (v["pc"], v["bytes"]) for k, v in dis["ghidra"].items()},
                         {k: (v["pc"], v["bytes"]) for k, v in b["symbols"].items()})
        self.assertEqual(len(dis["ghidra"]), 6)

    def test_reference_assembly(self):
        refs = get("SOURCE")["references"]
        for name, role, size, hooks, lo in (("boot", "03-boot-source", 212, 3, 0x84004e76),
                                             ("reinit", "02-reinit-source", 90, 1, 0x84004e1c)):
            r = refs[name]
            self.assertEqual((r["pc"], r["end"], r["bytes"], r["hook_words"], r["retained_bytes"]),
                             (lo, lo+size, size, hooks, size-hooks*4))
            self.assertNotEqual(r["original"], r["candidate"])
            d = Q / "workers" / role
            self.assertEqual(r["source"], sha(d / (name+"_reference.S")))
            self.assertEqual(r["linker"], sha((d if name == "boot" else Q) / (name+"_reference.ld")))

    def test_two_loader_captures(self):
        a, b = get("LOADER"), get("LOADER_OBS")
        self.assertEqual(a["cases"].keys(), b["cases"].keys())
        self.assertEqual(len({v["run_id"] for v in b["cases"].values()}), 8)
        for label, row in b["cases"].items():
            m = row["measurements"]
            self.assertEqual(a["cases"][label]["measurements"], m)
            for k in ("input_code", "input_data", "copied", "published_data"):
                self.assertEqual(row[k], a["cases"][label][k])
            for before, raw, after in (("before_code","input_code","copied"),("before_data","input_data","published_data")):
                sizes = row["lengths"]
                self.assertGreater(sizes[raw], 0)
                self.assertEqual([sizes[before], sizes[after]], [sizes[raw]]*2)
                self.assertEqual(row[before], hashlib.sha256(b"\xa5" * sizes[raw]).hexdigest())
            if label in ("candidate","repeated","previous"):
                self.assertEqual((m["result"], m["copies"], row["copied"]), (0, 2, row["input_code"]))
                self.assertNotEqual(row["published_data"], row["input_data"])
            else:
                self.assertEqual([m[k] for k in ("result","copies","io_writes","io_reads")], [-22,0,0,0])
                self.assertEqual((row["before_code"],row["before_data"]), (row["copied"],row["published_data"]))
        self.assertFalse(b["physical"] or b["production_selected"])

    def test_public_builder_and_cold_harts(self):
        b = get("BOOT")
        self.assertFalse(b["forced_ready"] or b["observer_writes"] or b["physical"])
        baseline = get("BOOT", PARENT)["cohorts"]["child"]
        for side, r in b["initializer"].items():
            self.assertEqual(r["public"], [["entry",0,0x84004e76,0x84000170],["returned",0,0x84000170,0]])
            self.assertEqual(r["reinit_public_entries"], 0)
            self.assertEqual([x[:2] for x in r["getters"]], [[0x8a,0x84004eca],[0x12,0x84004eee],[0x1d,0x84004f2c]])
            self.assertEqual([v for v in r["sequence"] if v[0] == "wait"], [["wait",100,0x84004f16]])
            self.assertTrue(r["pointer_publications_match"])
            self.assertEqual(r["resident_reads"], [[0x84004f0a,False],[0x84004f16,True]])
            self.assertEqual(r["rejoin_order"], ["small","regular","zero"])
            self.assertEqual([v["loop"] for v in r["sources"]], r["rejoin_order"] if side == "child" else [])
            obs = b["cohorts"][side]
            self.assertEqual((obs["allocated_id_count"],obs["descriptor_count"]), (2048,8192))
            for k in baseline.keys() - {"pre"}:
                self.assertEqual(obs[k], baseline[k], k)
            self.assertTrue(all(x == {"admission":0,"parked":[1]*8} for x in obs["parked_samples"]))

    def test_ordered_halfword_contents_and_rejoins(self):
        effects = get("BOOT_EFFECTS")
        self.assertEqual(effects["boot"], sha(Q / "BOOT.json"))
        self.assertEqual((effects["fixed_field_stores"],effects["table_stores"],effects["combined_stores"]), (15,73728,73743))
        b = get("BOOT")["initializer"]
        sy = get("PAIR")["build"]["symbols"]
        for side, rows in effects["cohorts"].items():
            self.assertEqual([x["table"] for x in rows], ["small","regular","zero"])
            for x in rows:
                n, k = x["halfwords"], x["table"]
                self.assertEqual(n, 16384 if k == "small" else 28672)
                data, log = hashlib.sha256(), hashlib.sha256()
                for i in range(n):
                    v = 0 if k == "zero" else i
                    data.update(struct.pack("<H", v))
                    log.update(struct.pack("<IH", 2*i, v))
                self.assertEqual((x["contents"],x["ordered"],x["store_width"]), (data.hexdigest(),log.hexdigest(),2))
                self.assertTrue(b[side]["loops"][k]["all_registers_matched"])
                if side == "child":
                    sym = sy["w26_zero_fill" if k == "zero" else "w26_index_fill"]
                    self.assertTrue(sym["pc"] <= x["store_pc"] < sym["pc"] + sym["bytes"])
                else:
                    self.assertEqual(x["store_pc"], get("PAIR")["build"]["loops"][k]["site"])

    def test_selected_capacity_and_separate_families(self):
        cap = get("CAPACITY")
        load = get("BOOT_EFFECTS")["capacity_load"]
        old_pop = Q.with_name("2026-12-05-npu-buffer-ownership")
        self.assertEqual((load["capacity"], load["w22_pair"]), (sha(Q / "CAPACITY.json"), sha(old_pop / "PAIR.json")))
        self.assertEqual((load["word"],load["pc"],load["width"],load["displacement"]), (0x8187a583,0x8405703a,4,-0x7e8))
        self.assertEqual(load["body_sha256"], get("PAIR", old_pop)["build"]["body_sha256"])
        self.assertEqual((cap["cell"],cap["boot"]), (0x3e900bc0,sha(Q / "BOOT.json")))
        for r in cap["cohorts"].values():
            self.assertEqual(r["reads"], [{"pc":0x8405703a,"hart":0,"count":2048,"value":28672}])
            self.assertEqual(r["samples"], dict.fromkeys(("published","builder_entry","builder_return","parked"),28672))
        hooks = get("SECONDARY_HOOKS")
        self.assertEqual(hooks["manifest"], get("PAIR")["build"]["manifest"])
        self.assertEqual([(x["site"],len(bytes.fromhex(x["after"])),x["rd"]) for x in hooks["hooks"]],
                         [(0x84004d80,6,0),(0x84004d92,4,0)])

    def test_pre_use_public_reset(self):
        r = get("RESET")
        self.assertEqual((r["device_owned_ids"],r["modeled_callees"],r["regular_fixture_limit"],r["secondary_entries"]), (0,[],28672,16384))
        self.assertEqual(set(r["cases"]), {f"h{h}:{n}" for h in (0,2,7) for n in (0,1)})
        for row in r["cases"].values():
            self.assertEqual((row["returned"],row["index_stores"],row["status_reads"],row["secondary_cursor"]), (0,16384,[1,1],[0,0]))
            self.assertTrue(row["regular_table_unchanged"])
            self.assertEqual([v[0] for v in row["marks"]],
                ["reset","acquire-A","acquired-A","acquire-B","acquired-B","release-A","release-B","reset-return"])
            self.assertEqual([(s["loop"],s["count"]) for s in row["sources"]], [("reset",16384)])

    def test_passive_prefixes_and_same_guest_handoff(self):
        p = get("PREFIX")["cases"]
        self.assertEqual(len(p), 18)
        for h in (0,7):
            for k, n in (("table-first",0),("table-middle",8192),("table-last",16383)):
                self.assertEqual(p[f"h{h}:{k}"]["index_stores"], n)
            for k, status in (("status-A",[0,0]),("status-B",[1,0])):
                self.assertEqual(p[f"h{h}:{k}"]["status_reads"], status)
            for k, curs in (("clear-consumer",[71,94]),("clear-producer",[0,94]),("release-A",[0,0]),("release-B",[0,0])):
                self.assertEqual(p[f"h{h}:{k}"]["secondary_cursor"], curs)
        r = get("RESET")["cases"]
        for key, v in get("HANDOFF")["cases"].items():
            self.assertTrue(v["same_guest"])
            self.assertEqual(v["mid_state"], r[key]["ranges"])
            self.assertEqual((v["held_id"],v["regular_total"],v["regular_cursor"][1]), (0x6fff,0,(v["old_producer"]+1)%0x7000))
            self.assertEqual((v["secondary_cursor"],v["regular_table_unchanged"]), ([0,0],False))
            self.assertEqual([x[0] for x in v["marks"]][7:9], ["reset-return","put"])

    def test_unchanged_production_and_rx_order(self):
        p, o = get("PRODUCTION"), get("ORDERING")
        self.assertEqual((p["components"],p["linked_tests"],p["production_selected"],p["physical"]), (23,25,False,False))
        self.assertEqual(p["raw"], get("PRODUCTION", PARENT)["raw"])
        self.assertEqual(len({r["fence_body"] for r in o["cohorts"].values()}), 1)
        self.assertLess(o["first_fence"], o["owner_store"])
        self.assertLess(o["owner_store"], o["second_fence"])
        self.assertEqual(o["cohorts"]["child"]["code"], get("LOADER")["cases"]["candidate"]["copied"])

    def test_all_twelve_reviewers(self):
        w, qa, checks, changes = get("WORKERS"), get("QUALIFIED"), get("CHECKS"), get("INTEGRATIONS")
        self.assertEqual((w["route"],w["model"],w["effort"]), ("https://api.openai.com/v1/responses","gpt-6.2-sol","max"))
        self.assertEqual(checks["workers"], sha(Q / "WORKERS.json"))
        self.assertEqual(checks["pair"], sha(Q / "PAIR.json"))
        self.assertEqual(set(qa), set(checks["checks"]))
        self.assertEqual(set(qa), set(w["workers"]))
        self.assertEqual({int(k[:2]) for k in qa}, set(range(1,13)))
        self.assertEqual(sum(x["tests"] for x in qa.values()), 214)
        self.assertEqual(sum(x["skipped"] for x in qa.values()), 0)
        self.assertEqual(sum(x["completed"] for row in w["workers"].values() for x in row["runs"]), w["confirmed_responses"])
        for role, row in w["workers"].items():
            self.assertEqual(row["runs"][-1]["status"], "submitted")
            self.assertEqual(row["runs"][-1]["files"], row["files"])
            self.assertGreater(qa[role]["tests"], 0)
            self.assertRegex(checks["checks"][role]["report_sha256"], "^[0-9a-f]{64}$")
            for f, pin in row["files"].items():
                integrated = sha(Q / "workers" / role / f)
                self.assertEqual(integrated, row["integrated"][f])
                if integrated != pin:
                    self.assertEqual(changes[role][f], {"submitted":pin,"integrated":integrated})


if __name__ == "__main__":
    unittest.main()
