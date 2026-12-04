"""Bind both experimental images to their loader, CPU histories and independently checked evidence."""
from hashlib import sha256
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
D = ROOT / "research/checkpoints/2026-12-05-npu-band-handoff"
W22 = D.with_name("2026-12-05-npu-buffer-ownership")


def data(name, directory=D):
    return json.loads((directory / (name + ".json")).read_bytes())


def sha(path):
    return sha256(path.read_bytes()).hexdigest()


class BandHandoff(unittest.TestCase):
    def test_two_matched_pairs_and_retained_bytes(self):
        a, b = (data(n)["build"] for n in ("PAIR", "FULL_PAIR"))
        self.assertEqual((a["parent"], a["parent_code"]), (sha(W22/"PAIR.json"), data("PAIR", W22)["build"]["code"]))
        self.assertEqual((b["parent"], b["parent_code"]), (sha(D/"PAIR.json"), a["code"]))
        self.assertEqual((a["source_lock"], b["source_lock"]), (sha(ROOT/"firmware/source-lock.json"),)*2)
        self.assertEqual(a["code"], "58deefd74ad32a6773f271649ba55783431b2a318dd6fe264c464e0419706360")
        self.assertEqual(b["code"], "55b5e9ad759c7b4b0b8af32e8ff560b41c0726207d06614baf92d5c4c13500ac")
        for dirname, files in (("band-handoff",a["sources"]), ("band-forward",b["source"])):
            directory = ROOT/"firmware/npu"/dirname
            self.assertEqual({p.name: sha(p) for p in directory.iterdir() if p.is_file()}, files)
        self.assertEqual({k: x["bytes"] for k,x in a["sections"].items() if x["stationary"]},
                         {".band_record": 94, ".band_special": 8})
        self.assertEqual(a["sections"][".band_publish"]["bytes"], 48)
        self.assertEqual((b["site"],b["link"],b["target"],b["function_bytes"]), (0x84009eb6,0x84009eba,0x84057400,514))
        self.assertEqual(b["sections"][".forward_constants"]["bytes"], 56)
        self.assertEqual([r["link"]-r["site"] for r in a["calls"]], [4,4])

    def test_linux_loader_rejects_bad_pairs_before_io(self):
        for name, count in (("PAIR",13), ("FULL_PAIR",11)):
            pair = data(name)
            rows = pair["loader"]["rows"]
            self.assertFalse(pair["physical"] or pair["production_selected"] or pair["loader"]["production_selected"])
            self.assertEqual(len(set(pair["build"]["redigested_refusals"])), count)
            for tag in ("candidate","repeated"):
                self.assertTrue(rows[tag]["published"] and rows[tag]["checked_pair"])
                self.assertEqual((rows[tag]["result"],rows[tag]["copied"]), (0,pair["build"]["code"]))
            bad = [rows[k] for k in ("mixed-code","mixed-data","corrupt-data-payload")] + list(pair["mixed"].values())
            self.assertEqual(len(bad), 5)
            for x in bad:
                self.assertEqual((x["result"],x["copies"],x["io_reads"],x["io_writes"]), (-22,0,0,0))

    def test_linked_extents_and_selected_production(self):
        l, p = data("LINKED"), data("PRODUCTION")
        self.assertEqual((l["publisher"],l["full"]), (sha(D/"PAIR.json"),sha(D/"FULL_PAIR.json")))
        self.assertEqual({k:(v["pc"],v["bytes"]) for k,v in l["ghidra"].items()},
                         {"w23_band_forward":(0x84057400,514),"w23_band_publish":(0x84057200,48),
                          "w23_band_record":(0x8400f386,94),"w23_band_special":(0x8400f508,8)})
        actual = l["composition"]
        self.assertTrue(actual["manifest_pin_checked"])
        self.assertEqual(actual["changed_call_sites"], sorted([0x84009eb6]+[r["site"] for r in data("PAIR")["build"]["calls"]]))
        self.assertEqual([r["start"] for r in actual["baseline"]["selected_core2_gate_hooks"]], [0x8400ec7e,0x8400ecc2,0x8400ece6])
        self.assertEqual(p["selected_comparison"], sha(W22/"PRODUCTION.json"))
        self.assertEqual((p["component_count"],p["linked_image_tests"],p["experimental_selected"]), (23,25,False))
        self.assertEqual(p["raw"], data("PRODUCTION",W22)["raw"])

    def test_fresh_cold_resets_do_not_reach_service(self):
        b, a = data("BOOT"), data("ADMISSION")
        self.assertFalse(b["forced_ready"] or b["observer_writes"] or b["physical"])
        self.assertEqual(a["boot"], sha(D/"BOOT.json"))
        self.assertEqual(set(b["cohorts"]), {"w22","publisher","forward"})
        for name,x in b["cohorts"].items():
            self.assertEqual((x["allocated_id_count"],x["descriptor_count"]), (2048,8192))
            self.assertEqual([(h,s) for h,s,_ in x["first_site_per_hart"]],
                             [(2,s) for s in ("hart2_entry","worker","gate_core2_startup_site","gate_core2_startup")])
            self.assertEqual(x["terminal_pcs"]["2"], 0x840400b2)
            self.assertTrue(all(r=={"parked":[1]*8,"admission":0} for r in x["parked_samples"]))
            self.assertTrue(a["actual_resets"][name]["before_service"])
            for k in ("rx_service","source_writer","original_writer","source_publish","original_publish","gate_core2_outer","gate_core2_idle"):
                self.assertEqual(x["observed_sites"][k], 0)
        for k in ("descriptor_events","pop_port_trace","l2"):
            self.assertEqual(len({x[k] for x in b["cohorts"].values()}), 1)

    def test_normal_service_and_cursor_publication(self):
        s = data("SERVICE")
        self.assertFalse(s["physical"] or s["irq_synthesized"] or s["engine_retirement_observed"])
        self.assertEqual(s["cohorts"], {"w22":data("PAIR",W22)["build"]["code"],"publisher":data("PAIR")["build"]["code"],
                                         "full":data("FULL_PAIR")["build"]["code"]})
        c = s["cases"]
        self.assertEqual(len(c), 12)
        self.assertEqual((c["idle"]["returned"],c["no-free"]["refused"],c["capped-budget"]["forwarded"]), (0,1,128))
        self.assertEqual(c["one-after-batch"]["publisher_arguments"], [[1,8],[1,1]])
        self.assertEqual(c["two-batches"]["publisher_arguments"], [[1,8],[1,8]])
        self.assertEqual(c["refusal-on-eighth"]["publisher_arguments"], [[0,7]])
        self.assertEqual(c["refusal-after-batch"]["publisher_arguments"], [[0,8]])
        self.assertNotEqual(c["cross-band-wrap"]["band"], c["cross-band-wrap"]["rx_ring"])
        eight = c["exact-eight"]
        self.assertEqual((eight["publisher_arguments"],eight["indices"][-1][1],eight["final_band"]), ([[0,8]],4,4))

    def test_pending_reads_are_not_handoffs(self):
        w = data("WAITS")
        self.assertEqual((len(w["cases"]),w["physical"]), (14,False))
        for band in (0,1):
            def get(name):
                return w["cases"][f"{band}:{name}"]["record"]
            for phase in ("current","next","readback"):
                r = get(phase+"-pending")
                self.assertTrue(r["delay"]["pending"] and r["source_slot_rearmed"])
                self.assertFalse(r["source_cursor_advanced"])
                self.assertEqual((r["indices"],r["allocated_cursor"]), ([],251))
                self.assertEqual(r["tx_unchanged"], phase!="readback")
                self.assertEqual(r["delay"]["ownership_stores"], int(phase=="readback"))
            self.assertEqual(get("both-offered")["delay"]["full_countdowns"], 2)
            self.assertEqual(get("posted-on-second")["delay"]["attempts"]["readback"], 2)

    def test_cpu_order_is_not_peer_completion(self):
        x, s = data("CHRONOLOGY"), data("SERVICE")
        self.assertEqual(x["service"], sha(D/"SERVICE.json"))
        self.assertEqual(set(x["results"]), set(s["cases"]))
        for k,r in x["results"].items():
            self.assertEqual(x["provenance"][k]["external_effects"], s["cases"][k]["ordered"])
            self.assertEqual((r["peer_completion"],r["message_irq_acks"]), ("not-assessed",0))
        r = x["results"]["exact-eight"]
        self.assertEqual((r["matching_owner_readbacks"],r["outgoing_ownership_stores"],r["handoff_returns"]), (8,8,8))
        self.assertLess(r["rx_publications"][0]["seq"],r["band_publications"][0]["seq"])

    def test_selected_control_changes_and_observed_prefix(self):
        c = data("CONTROL_OWNER")
        self.assertEqual((c["matched"],c["observer_writes"],c["physical"]), (339,False,False))
        self.assertEqual([(r["at"],r["values"]) for r in c["changes"][1:]],
                         [("333.after",{"core2_enable":1}),("338.after",{"selected_mode":3,"service":1}),("339.after",{"core2_mode":3})])
        self.assertTrue(all(not r["values"].get("start") for r in c["changes"]))
        self.assertEqual({(r["name"],r["first"],r["hart"],r["count"]) for r in c["observed_pc_entries"]},
                         {(n,"after-9",2,1) for n in ("hart2_entry","worker","gate_core2_startup_site","gate_core2_startup")})
        z = c["terminal_barrier"]
        self.assertEqual((z["parked"],z["ready"],z["drained"],z["released"]), ([1]*8,[0]*8,[0]*5,0))

    def test_independent_standalone_entries(self):
        o, c = data("OUTER"), data("COPY")
        self.assertEqual((o["active_outer"],o["linked_into_candidate"],o["modeled_callees"]), ("native",False,[]))
        self.assertEqual((o["build"]["function_bytes"],len(o["cases"])), (522,15))
        self.assertTrue(all(len(x["ordered"])==64 and x["events"]>0 for x in o["cases"].values()))
        self.assertFalse(o["engine_retirement_observed"] or c["hardware_completion_observed"])
        self.assertEqual(c["worker_edges"], "static only")
        for role,row in c["images"].items():
            for key,r in row["cases"].items():
                self.assertEqual(r["first_pc"], 0x8400e87a)
                if key.endswith(":empty"):
                    self.assertEqual((r["stop"],r["returned"],r["abi_restored"]), ("empty-return",0,True))
                else:
                    self.assertEqual(r["stop"], "retail-first-done-load" if role=="W23_RETAIL" else "checked-target-before-access")

    def test_actual_worker_lineage_and_local_qualification(self):
        w,q,edits = data("WORKERS"),data("QUALIFIED"),data("INTEGRATIONS")
        self.assertEqual((w["route"],w["model"],w["effort"]), ("https://api.openai.com/v1/responses","gpt-6.2-sol","max"))
        self.assertEqual(set(w["workers"]),set(q))
        self.assertEqual((len(q),sum(x.get("tests",0) for x in q.values()),sum("rv32" in x for x in q.values())), (12,125,3))
        self.assertFalse(any(x.get("skipped",0) for x in q.values()))
        total = 0
        for role,x in w["workers"].items():
            self.assertEqual(x["runs"][-1]["status"], "submitted")
            total += sum(run["completed"]+run["incomplete"] for run in x["runs"])
            for name, submitted in x["files"].items():
                integrated = sha(D/"workers"/role/name)
                self.assertEqual(integrated,x["integrated"][name])
                if integrated!=submitted:
                    self.assertEqual(edits[role][name], {"submitted":submitted,"integrated":integrated})
        self.assertEqual(total,w["submitted_lineage_responses"])
        self.assertEqual(set(w["unsubmitted_followups"]),{"09-band-ring-binding"})
        reason = w["unsubmitted_followups"]["09-band-ring-binding"]
        self.assertEqual((reason["http_status"],reason["artifacts_integrated"],reason["retry_or_reroute"]),(400,False,False))
        self.assertEqual(total+reason["confirmed_responses_before_denial"],w["confirmed_responses"])
