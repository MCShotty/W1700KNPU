"""Public RX entry, linked ordinary service, actual loader and closed-reset evidence."""
from hashlib import sha256
import json
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
D=ROOT/"research/checkpoints/2026-12-05-npu-outer-service"
W23=D.with_name("2026-12-05-npu-band-handoff")
FW=ROOT/"firmware/npu/outer-service"
CODE="493f96396713f8d23fd77ad17dc2e40a56a23624f64b88642cc1c4ea784123ab"


def data(name,base=D):
    return json.loads((base/(name+".json")).read_bytes())


def sha(path):
    return sha256(path.read_bytes()).hexdigest()


class OuterService(unittest.TestCase):
    def test_real_parent_link_layout_and_fallback(self):
        b=data("PAIR")["build"];prev=data("FULL_PAIR",W23)["build"]
        self.assertEqual((b["parent"],b["parent_code"],b["parent_data"]), (sha(W23/"FULL_PAIR.json"),prev["code"],prev["data"]))
        self.assertEqual((b["code"],b["source_lock"],b["manifest"]), (CODE,sha(ROOT/"firmware/source-lock.json"),data("PRODUCTION",W23)["raw"]["manifest.json"]))
        self.assertEqual(b["sources"], {p.name:sha(p) for p in FW.iterdir() if p.is_file()})
        self.assertEqual(b["source_selectors"], [0,1])
        self.assertEqual(b["caller_links"], {"0x8400ed8e":"0x8400ed92","0x8400edd8":"0x8400eddc"})
        self.assertEqual({n:(x["pc"],x["bytes"]) for n,x in b["sections"].items()},
                         {".outer_entry":(0x84009da4,4),".outer_dispatch":(0x84058800,20),".outer_text":(0x84058814,490)})
        self.assertEqual(b["externals"], {"native_pop_id":0x84004c16,"native_put_id":0x84004b96,"native_empty_diag":0x8400bad6,
                                          "w23_band_forward":0x84057400,"w23_band_publish":0x84057200,"w24_native_after_first":0x84009da8})
        self.assertEqual(len(set(b["redigested_refusals"])),16)

    def test_actual_loader_byte_snapshots(self):
        pair=data("PAIR");l=data("LOADER");rows=l["cases"]
        self.assertEqual(l["pair"],sha(D/"PAIR.json"))
        self.assertEqual((l["source"],l["observer"]),(pair["loader"]["kernel_source"],pair["loader"]["binary"]))
        self.assertEqual(rows["candidate"],rows["repeated"])
        self.assertEqual(rows["candidate"]["copied"],CODE)
        self.assertEqual(rows["previous"]["copied"],data("FULL_PAIR",W23)["build"]["code"])
        self.assertFalse(pair["physical"] or pair["production_selected"])
        good={k for k,v in rows.items() if v["measurements"]["result"]==0}
        self.assertEqual(good,{"candidate","repeated","previous"})
        bad=set(rows)-good
        self.assertEqual(bad, {"mixed-code","mixed-data","new-code-parent-data","parent-code-new-data","corrupt-data-payload"})
        for k in bad:
            x=rows[k]["measurements"]
            self.assertEqual((x["result"],x["copies"],x["io_reads"],x["io_writes"],x["requests"]),(-22,0,0,0,2))
            self.assertFalse(x["exposed"] or x["published"])
        self.assertEqual(len({rows[k]["copied"] for k in bad}),1)
        self.assertEqual(len({rows[k]["published_data"] for k in bad}),1)
        self.assertNotIn(rows["candidate"]["published_data"],{rows[k]["published_data"] for k in bad})

    def test_selected_ordering_is_in_the_copied_code(self):
        z=data("ORDERING");p=data("PAIR");self.assertEqual(z["pair"],sha(D/"PAIR.json"))
        self.assertEqual(z["original_qualification"],sha(D.with_name("2026-12-04-rx-order-pair")/"PAIR.json"))
        self.assertEqual((z["first_fence"],z["owner_store"],z["second_fence"],z["rejoin"]),
                         (0x8405402e,0x84054032,0x84054034,0x8400f602))
        self.assertEqual(z["cohorts"]["child"]["code"],p["loader"]["rows"]["candidate"]["copied"])
        self.assertEqual({r["body"] for r in z["cohorts"].values()},
                         {"5f200593e372f082263e328a1d887dcff8f03e2d115e1ba5671613473c08c685"})

    def test_independent_disassembly_and_production(self):
        x=data("LINKED");b=data("PAIR")["build"]
        self.assertEqual((x["pair"],x["elf"],x["manifest"]),(sha(D/"PAIR.json"),b["elf"],b["manifest"]))
        for fn,sec in (("w24_public_rx",".outer_entry"),("w24_dispatch",".outer_dispatch"),("w24_rx_service",".outer_text")):
            row=x["ghidra"][fn];s=b["sections"][sec]
            self.assertEqual((row["pc"],row["bytes"],row["section_sha"]),(s["pc"],s["bytes"],s["sha256"]))
            self.assertTrue(row["evidence_id"].startswith("ev_"))
        prod=data("PRODUCTION")
        self.assertEqual((prod["components"],prod["linked_tests"],prod["selected_outer"]),(23,25,False))
        self.assertEqual((prod["production"],prod["raw"]),(sha(W23/"PRODUCTION.json"),data("PRODUCTION",W23)["raw"]))

    def test_real_public_caller_and_nested_helper_links(self):
        s=data("SERVICE");c=s["cases"];b=data("PAIR")["build"]
        self.assertEqual((s["pair"],s["parent"],s["child"]),(sha(D/"PAIR.json"),b["parent_code"],CODE))
        self.assertEqual((len(c),sum(r["independent_complete_store_oracle"] for r in c.values())),(29,15))
        self.assertEqual((s["modeled_callees"],s["modeled_instruction_inputs"]),([],{"mhartid":2}))
        self.assertFalse(s["engine_completion_observed"] or s["physical"] or s["irq_synthesized"])
        for row in c.values():
            self.assertEqual(row["entries"],{"parent":[0x84009da4],"child":[0x84009da4,0x84058800,0x84058814]})
            self.assertEqual(len(row["ordered"]),64)
            for which,calls in row["calls"].items():
                for name,site,target,link in calls:
                    self.assertIn(link-site,(2,4))
                    self.assertEqual(target,{"pop":0x84004c16,"forward":0x84057400,"publish":0x84057200,"empty-delay":0x8400bad6}[name])
                    self.assertTrue(0x84009da4<=site<0x84009fc8 if which=="parent" else 0x84058814<=site<0x840589fe)
        self.assertNotEqual(c["mixed-eight"]["stack_output"]["parent"],c["mixed-eight"]["stack_output"]["child"])

    def test_budgets_batching_and_real_delay(self):
        c=data("SERVICE")["cases"]
        self.assertEqual(c["mixed-eight"]["publications"],[[0,8]])
        self.assertEqual(c["mixed-two-groups-tail"]["publications"],[[0,8],[1,8],[1,3]])
        self.assertEqual((c["mixed-refusal-eighth"]["publications"],c["mixed-refusal-eighth"]["refused"]),([[0,7]],1))
        self.assertEqual([c[n]["accepted"] for n in ("zero-empty","zero-over-cap","boundary-127","boundary-128","boundary-129","unsigned-high-cap")],
                         [0,131,127,128,128,128])
        for k in ("delay-empty","delay-after-tail","delay-after-eight"):
            self.assertEqual(c[k]["empty_delay_stores"],150)
        self.assertEqual(c["diag-non-one"]["empty_delay_stores"],0)
        x=data("PROJECTIONS")
        self.assertEqual(x["service"],sha(D/"SERVICE.json"))
        self.assertEqual(set(x["mixed_batch"]),set(c))
        self.assertEqual(set(x["cursor_state"]),set(c))
        self.assertEqual(x["budget"]["zero-over-cap"],[0,2**32-131,131,131,"empty"])
        self.assertEqual(x["budget"]["unsigned-high-cap"],[128,0,128,128,"budget"])
        self.assertEqual(x["empty_delay"]["W24_CHILD_CODE"],x["empty_delay"]["W24_PARENT_CODE"])

    def test_pending_loads_and_delayed_echo(self):
        x=data("PREFIX");self.assertEqual((x["pair"],len(x["cases"]),x["physical"]),(sha(D/"PAIR.json"),8,False))
        for b in (0,1):
            for phase in ("current","next","readback"):
                r=x["cases"][f"{b}:{phase}-prefix"]
                self.assertIsNone(r["returned"])
                self.assertEqual((r["ports"],r["source_status"],r["id_cursor"],r["cursor"]),([],0x800,251,1023))
                self.assertEqual((r["polls"][phase],r["reads"].get(phase,0)),(1,0))
                self.assertEqual((r["txwi_unchanged"],r["owner_stores"]),(phase!="readback",int(phase=="readback")))
            d=x["cases"][f"{b}:posted-second"]
            self.assertEqual((d["returned"],d["scratch_stores"],d["echoes"],d["owner_stores"],d["reads"]["readback"]),(1,10000,1,2,2))

    def test_reset_never_enters_new_service(self):
        b=data("BOOT");orig=data("BOOT",W23)["cohorts"]["forward"]
        self.assertFalse(b["physical"] or b["forced_ready"] or b["observer_writes"])
        self.assertEqual((b["pair"],b["previous"]),(sha(D/"PAIR.json"),sha(W23/"BOOT.json")))
        for label,row in b["cohorts"].items():
            self.assertEqual(row["pre"]["code"]["sha256"],data("PAIR")["build"]["parent_code"] if label=="parent" else CODE)
            self.assertEqual(row["terminal_pcs"]["2"],0x840400b2)
            self.assertEqual((row["allocated_id_count"],row["descriptor_count"]),(2048,8192))
            for k in ("outer_c","outer_dispatch","rx_service","source_writer","source_publish"):
                self.assertEqual(row["observed_sites"][k],0)
            self.assertEqual(row["parked_samples"],[{"admission":0,"parked":[1]*8}]*5)
            for k in ("first_site_per_hart","l2","pop_port_trace","descriptor_events","terminal_pcs"):
                self.assertEqual(row[k],orig[k])

    def test_worker_results_are_bound_to_real_submissions(self):
        workers,qa,checks=data("WORKERS"),data("QUALIFIED"),data("WORK_CHECKS")
        self.assertEqual((workers["route"],workers["model"],workers["effort"]),
                         ("https://api.openai.com/v1/responses","gpt-6.2-sol","max"))
        self.assertEqual(set(workers["workers"]),set(qa))
        self.assertEqual(len(qa),12)
        self.assertTrue(all(x["tests"]>0 and x["skipped"]==0 for x in qa.values()))
        completed=0;edits=data("INTEGRATIONS") if (D/"INTEGRATIONS.json").exists() else {}
        for role,res in workers["workers"].items():
            self.assertEqual(res["runs"][-1]["status"],"submitted")
            completed+=sum(r["completed"]+r["incomplete"] for r in res["runs"])
            for name,h in res["files"].items():
                integrated=sha(D/"workers"/role/name)
                self.assertEqual(integrated,res["integrated"][name])
                if integrated!=h:self.assertEqual(edits[role][name],{"submitted":h,"integrated":integrated})
        self.assertEqual(completed,workers["confirmed_responses"])
        for interrupted in workers["incomplete_transport"]:
            self.assertFalse(interrupted["counted"])
            self.assertEqual(interrupted["http_headers"],200)
            self.assertIn(interrupted["receipt"],{t["digest"] for t in workers["workers"][interrupted["role"]]["runs"]})
        self.assertEqual(workers["retained_files"],data("RETAINED_FILES"))
        for role,items in workers["retained_files"].items():
            for name,v in items.items():
                self.assertEqual(sha(D/"workers"/role/name),workers["workers"][role]["runs"][v["run"]]["files"][v["source"]])
        v=checks["results"]
        self.assertEqual(checks["service"],sha(D/"SERVICE.json"))
        self.assertEqual((v["bytes"]["negative_control_count"],v["reset"]["status"]),(13,"match"))
        self.assertEqual((v["callers"]["caller_edges"],v["callers"]["ordinary_cases"],v["callers"]["natural_selection_observed"]),(2,29,False))
        self.assertEqual(len(v["loader"]["refused_without_side_effects"]),5)
        self.assertEqual(set(v["fields"]),{"ready","refused","empty"})
        self.assertEqual(v["static"]["parent"]["overlay_sha256"],CODE)
        self.assertTrue(all(r["counter_match"]=={"parent":True,"child":True} for r in v["profile"].values()))
