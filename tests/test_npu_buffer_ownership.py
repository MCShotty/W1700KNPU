"""Bind RX buffer implementation, cold traces, legal concurrent histories and STOP evidence."""
from hashlib import sha256
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
D = ROOT / "research/checkpoints/2026-12-05-npu-buffer-ownership"
P = D.with_name("2026-12-05-npu-rx-startup-integration")
FW = ROOT / "firmware/npu/rx-buffers"


def data(name, base=D):
    return json.loads((base / (name + ".json")).read_bytes())


def sha(file):
    return sha256(file.read_bytes()).hexdigest()


class BufferOwnership(unittest.TestCase):
    def test_page_and_single_call_target(self):
        p = data("PAIR")
        b, st = p["build"], data("STATIC")
        self.assertEqual(b["parent_receipt"], sha(P / "PAIR.json"))
        self.assertEqual(b["parent_code"], data("PAIR", P)["build"]["code"])
        self.assertEqual(b["source_lock"], sha(ROOT / "firmware/source-lock.json"))
        self.assertEqual({f.name: sha(f) for f in FW.iterdir() if f.is_file()}, b["source"])
        self.assertEqual((b["site"], b["target"], b["call"], b["return_pc"], b["original"], b["bytes"]),
                         (0x84055bf2, 0x84057000, 0x84055c32, 0x84055c34, 0x84004c16, 144))
        self.assertEqual(b["rejected_header_page"], {"at": 0x84056000, "component": "headers", "end": 0x840561be})
        self.assertEqual(st["pair"], sha(D / "PAIR.json"))
        self.assertEqual(st["layout"]["allowed_code_spans"], [[b["site"], b["site"]+4], [b["target"], b["target"]+144]])
        self.assertEqual(st["layout"]["allowed_raw_data_span"], [0x6440, 0x6460])
        self.assertTrue(st["layout"]["all_other_bytes_equal"])
        self.assertEqual(st["ghidra"]["w19_rx_id_pop_4c16"]["verified_instruction"], "0x84057030: lw zero, 0x0, a0")
        self.assertFalse(p["hardware"] or p["production_selected"])

    def test_loader_and_corruption_controls(self):
        p = data("PAIR")
        rows = p["loader"]["rows"]
        for label in ("candidate", "repeated"):
            self.assertTrue(rows[label]["checked_pair"] and rows[label]["published"])
            self.assertEqual((rows[label]["copied"], rows[label]["result"]), (p["build"]["code"], 0))
        bad = [rows[k] for k in ("mixed-code", "mixed-data", "corrupt-data-payload")] + list(p["mixed"].values())
        self.assertEqual(len(bad), 5)
        for x in bad:
            self.assertEqual(x["result"], -22)
            self.assertFalse(any(x[k] for k in ("copies","io_reads","io_writes","published","exposed","module_pins","random_calls")))
        self.assertEqual(len(set(p["build"]["redigested_refusals"])), 10)
        prod=data("PRODUCTION")
        self.assertEqual((len(prod["components"]),prod["linked_image_tests"]),(23,25))
        self.assertEqual((prod["raw"]["CODE.bin"],prod["lock"]),(rows["parent"]["copied"],p["build"]["source_lock"]))
        self.assertFalse(prod["experimental_selected"] or prod["physical"])

    def test_cold_status_load_is_not_a_readback_from_x0(self):
        b, st = data("BOOT"), data("STATIC")
        self.assertEqual((b["pair"], b["parent_boot"], st["boot"]), (sha(D/"PAIR.json"), sha(P/"BOOT.json"), sha(D/"BOOT.json")))
        first, child = b["pops"]["parent"], b["pops"]["child"]
        self.assertEqual((first["entry"], child["entry"]), (0x84004c16, 0x84057000))
        for p in (first, child):
            self.assertEqual(p["counts"], {"call": 2048, "entry": 2048, "return": 2048})
            self.assertEqual((p["link"], p["port_accesses"]), (0x84055c34, 6144))
            self.assertEqual([p["first"][0], p["last"][0]], [0, 2047])
            self.assertFalse(p["observer_writes"] or p["hardware_grant_observed"])
        self.assertEqual((first["status_values"], first["status_discarded"]), ([0x10000], 0))
        self.assertEqual((child["status_values"], child["status_discarded"]), ([], 2048))
        self.assertIsNone(child["first"][2][2])
        self.assertEqual(first["normalized"], child["normalized"])
        self.assertEqual(st["reset"]["normalized_pop_sha256"], first["normalized"])
        parent = b["views"]["parent"]
        self.assertEqual(parent, data("BOOT", P)["views"]["startup"])
        self.assertNotEqual(parent["pre"]["code"]["sha256"], b["views"]["child"]["pre"]["code"]["sha256"])
        self.assertEqual({k:v for k,v in parent.items() if k!="pre"}, {k:v for k,v in b["views"]["child"].items() if k!="pre"})

    def test_hart_contention_and_independently_checked_prefixes(self):
        s, c = data("SHARED_POP"), data("CERTIFICATES")
        self.assertEqual(s["pair"], sha(D/"PAIR.json"))
        self.assertEqual(c["shared"], sha(D/"SHARED_POP.json"))
        self.assertEqual(c["verifier"], sha(D/"workers/01-pop-history/rx_id_pop_history.py"))
        self.assertEqual(set(c["cases"]), set(s["cases"]))
        self.assertEqual((len(c["cases"]), sum(r["complete"] for r in c["cases"].values())), (144, 48))
        for k, row in s["cases"].items():
            with self.subTest(k=k):
                self.assertEqual(c["cases"][k]["complete"], len(row["returns"]) == 2)
                self.assertEqual(row["read_pcs"], [0x84004c44, 0x84057030])
                self.assertGreaterEqual(row["pending_probes"], 2)
                if k.endswith(":both-pending"):
                    self.assertEqual((row["returns"], row["released"], row["active"]), ([], [], None))
                    self.assertEqual(len(row["pending"]), 2)
        held = s["cases"]["0-7:grant-0-7:two-ordinary:before-first-release"]
        self.assertEqual((held["cursor"], held["active"], held["pending"], held["returns"], held["released"]), (4, 0, [7], [], []))
        rev = s["cases"]["0-7:grant-0-7:occupied-ffff-then-empty:second-returns-first"]
        self.assertEqual((rev["successes"], rev["empty"], rev["return_order"], rev["returns"]),
                         (1, 1, [7, 0], [[0, 0xffffffff], [7, 0xffffffff]]))
        self.assertFalse(s["hardware_grant_observed"] or s["physical"] or c["physical"])

    def test_actual_startup_caller_consumption_vs_issue(self):
        r = data("CALLER")
        self.assertEqual(r["pair"], sha(D/"PAIR.json"))
        self.assertFalse(r["pop_stub"] or r["physical"])
        cases = r["cases"]
        self.assertEqual(len(cases), 6)
        for c in cases.values():
            self.assertEqual((c["pops"], c["caller_issued"]+c["caller_refused"]), (2048,2048))
            self.assertEqual([e[0] for e in c["publication"]], [1024,1024,2048,2048])
            self.assertTrue(c["guards_intact"])
        self.assertEqual(cases["empty"]["caller_issued"], 0)
        self.assertEqual(cases["ring-one-only"]["caller_issued"], 1024)
        self.assertEqual(cases["wrap-mid-ring"]["final_cursor"], (8150+1900)%8192)
        c = cases["occupied-ffff"]
        self.assertEqual((c["pop_consumed"], c["caller_issued"], c["caller_refused"]), (6,5,2043))

    def test_other_runtime_caller_keeps_original_pop(self):
        r = data("RUNTIME")
        self.assertEqual((r["original_pop"], r["runtime_return"], r["startup_return"]), (0x84004c16, 0x84009e78, 0x84055c34))
        self.assertEqual(len(r["runtime"]["cases"]), 16)
        self.assertNotEqual(r["runtime"]["layout"]["parent_code"], r["runtime"]["layout"]["child_code"])
        for ring in (0,1):
            cases = r["runtime"]["cases"]
            self.assertEqual(cases[f"{ring}:empty-pop:pop-return"]["pop_a0"], 0xffffffff)
            self.assertIsNone(cases[f"{ring}:no-descriptor:boundary"]["pop_link"])
            self.assertEqual(cases[f"{ring}:owned:pop-return"]["pc"], 0x84009e78)
        self.assertFalse(r["physical"] or r["device_irq"])

    def test_whole_stop_callback_and_irq_completion(self):
        b, o = data("STOP_BUS"), data("OWNERS")
        self.assertEqual(b["stop"], sha(P/"STOP_OWNER.json"))
        self.assertEqual(o["stop_bus"], sha(D/"STOP_BUS.json"))
        self.assertEqual(b["irq_source_sha256"], sha(ROOT/"tests/npu/admission-platform-emulation.c"))
        self.assertEqual(b["matched"], 10)
        self.assertEqual(b["stopped_before"], 11)
        self.assertEqual(len(b["monitors"]["gdma"]), 10)
        for serial, n, accesses in (("8",464,144),("9",491,151),("10",471,151)):
            s=b["callbacks"][serial]
            self.assertEqual((s["cpu_harts"],s["data_accesses"]), ({"0":n},accesses))
            self.assertEqual(s["per_named_function"]["outside-named-functions"],18)
            self.assertTrue(all(not matches for matches in s["engine_register_intersections"].values()))
            self.assertEqual([(x["pc"],x["value"]) for x in s["external_writes"] if x["address"]==0x0c200004],[(0x840030dc,9)])
        self.assertFalse(o["physical"] or o["qdma"]["retirement"] or o["gdma"]["drain"]["platform_retirement_proven"])
        self.assertIsNone(o["gdma"]["generation"]["engine_generation_observed"])
        self.assertEqual((len(o["qdma"]["transitions"]),o["pending_tx_owner"]), (17,"retain"))

    def test_ordinary_catalog_boundaries_and_refusals(self):
        r=data("CATALOG")
        self.assertEqual(r["executed_on"],["TX7","W20"])
        self.assertTrue(r["child_leaf_identical"])
        ref=r["reference"]
        self.assertEqual([(s["selector"],len(s["defined"])) for s in ref["selectors"]],[(0,6),(1,18)])
        self.assertEqual((ref["defined"],ref["absent_count"],ref["zero_size_defined"]),(24,232,[]))
        self.assertEqual(ref["positive"]["histories"],25)
        b=ref["exhaustion"]
        self.assertEqual((b["gap_to_pool"],b["native_start_bound_refusals"],b["native_quota_refusals"]),(0,2,0))
        self.assertTrue(b["start_bound_reachable"])
        self.assertFalse(b["quota_reachable"] or r["physical"])

    def test_direct_workers_finish_and_artifacts_match(self):
        w, q = data("WORKERS"), data("QUALIFIED")
        edits=data("INTEGRATIONS")
        self.assertEqual((w["route"],w["model"],w["effort"]), ("https://api.openai.com/v1/responses","gpt-6.2-sol","max"))
        self.assertEqual(len(w["workers"]),12)
        self.assertEqual(set(q),set(w["workers"]))
        calls=0
        for role,worker in w["workers"].items():
            runs=worker["runs"]
            self.assertEqual(runs[-1]["status"],"submitted")
            calls+=sum(x["completed"]+x["incomplete"] for x in runs)
            self.assertEqual(worker["integrated"],{f.name:sha(f) for f in (D/"workers"/role).iterdir() if f.is_file()})
            self.assertEqual({f:{"submitted":worker["files"][f],"integrated":h} for f,h in worker["integrated"].items()
                              if worker["files"][f]!=h},edits.get(role,{}))
            self.assertEqual(q[role].get("skipped",0),0)
            self.assertTrue(q[role].get("tests",0)>0 or (q[role].get("hosted") and q[role].get("rv32")))
        self.assertEqual(calls,w["confirmed_responses"])
