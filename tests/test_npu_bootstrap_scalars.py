"""Portable W30 scalar and paired-PCI evidence; private capture replay lives with the checkpoint."""
import hashlib
import json
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1];Q=ROOT/"research/checkpoints/2026-12-05-npu-bootstrap-scalars"
W29=Q.with_name("2026-12-05-npu-bootstrap-delivery");FW=ROOT/"firmware/npu/bootstrap-scalars"
OPS=[18,32,8,23,7,12];KEYS=["band","store","first","second","third"]
CODE="6104a1fd77b253980a0f69b3ebd1cf4bff7dd159bed9c5f4d88ad906bbfa9e0d"
def get(k,d=Q):return json.loads((d/(k+".json")).read_bytes())
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def norm(obj):return hashlib.sha256(json.dumps(obj,sort_keys=True,separators=(",",":")).encode()).hexdigest()
def bl(pc,word):return pc+((((word&0x3ffffff)^0x2000000)-0x2000000)<<2)

class BootstrapScalars(unittest.TestCase):
    def test_stationary_pair_and_source(self):
        pair=get("PAIR");b=pair["build"];s=get("SOURCE");self.assertEqual(b["parent"],sha(W29/"PAIR.json"))
        self.assertEqual((b["code"],b["parent_code"]),(CODE,get("PAIR",W29)["build"]["code"]))
        self.assertFalse(pair["production_selected"] or pair["physical"])
        self.assertEqual(b["source"],{f.name:sha(f) for f in FW.iterdir() if f.is_file()})
        self.assertEqual({n:v["bytes"] for n,v in b["sections"].items()},{".sc_force":100,".sc_band0":26,".sc_routes":216,".sc_text":28})
        self.assertEqual((len(set(b["redigested_refusals"])),len(b["symbols"]),b["different_code_bytes"]),(30,10,225))
        self.assertEqual((s["pair"],s["candidate_elf"],s["reference_elf"]),(sha(Q/"PAIR.json"),b["elf"],b["reference_elf"]))
        self.assertNotEqual(s["independent_elf"],s["reference_elf"]);d,=(Q/"workers").glob("02-*")
        self.assertEqual((s["source"],s["linker"]),(sha(d/"reference.S"),sha(d/"reference.ld")))
        for k,size,n in (("band0",26,4),("force",100,16)):
            v=s["setters"][k];self.assertEqual((v["bytes"],v["replacement_bytes"],v["different_bytes"],v["original"]),(size,n,n,b["original"][k]))
            self.assertEqual(v["candidate"],b["sections"][".sc_"+k]["sha256"])

    def test_compiled_extents_are_not_reachability(self):
        r=get("LINKED");b=get("PAIR")["build"];self.assertEqual((r["pair"],r["elf"]),(sha(Q/"PAIR.json"),b["elf"]))
        self.assertEqual(set(r["symbols"]),set(b["symbols"]))
        for n,v in r["symbols"].items():
            self.assertEqual((v["pc"],v["elf_bytes"]),(b["symbols"][n]["pc"],b["symbols"][n]["bytes"]))
            self.assertEqual(v["analyzed_bytes"],{"w30_band0":6,"w30_force":10}.get(n,v["elf_bytes"]));self.assertTrue(v["evidence"])

    def test_loader_and_nonpromotion(self):
        a=get("LOADER_OBS");b=get("LOADER");rows=get("PAIR")["loader"]["rows"]
        self.assertEqual(len(a["cases"]),8);self.assertEqual(set(a["cases"]),set(b["cases"]))
        for n,row in a["cases"].items():
            r=b["cases"][n];self.assertEqual(r,{k:row[k] for k in r});self.assertEqual(len(row["lengths"]),6);m=row["measurements"]
            if n in ("previous","candidate","repeated"):
                code=get("PAIR",W29)["build"]["code"] if n=="previous" else CODE
                self.assertEqual((m["result"],m["copies"],m["published"],row["copied"]),(0,2,True,code))
                self.assertNotEqual(row["published_data"],row["input_data"])
            else:
                self.assertEqual((m["result"],m["copies"],m["published"],m["exposed"],m["io_writes"]),(-22,0,False,False,0))
                self.assertEqual((row["copied"],row["published_data"]),(row["before_code"],row["before_data"]))
        self.assertEqual(a["cases"]["candidate"]["published_data"],rows["candidate"]["runtime_data"]);self.assertFalse(a["physical"] or a["production_selected"])

    def test_paired_pci_native_chain(self):
        r=get("PCI");h=get("HOST");self.assertEqual((r["previous"],r["guest_previous"]),(sha(W29/"PROVIDER.json"),sha(W29/"DELIVERY.json")))
        self.assertEqual(r["cohorts"]["parent"],r["cohorts"]["child"]);v=r["cohorts"]["child"]
        self.assertEqual(v["functions"],h["functions"]);self.assertEqual(v["module_pins"],h["modules"]);self.assertEqual(len(h["elf"]),4)
        self.assertEqual(v["events"][:2],[["enter","mt7996_pci_probe","companion"],["enter","mt7996_pci_probe","primary"]])
        self.assertEqual(v["events"][-1],["inner-resume","airoha_npu_wlan_init_session"]);self.assertTrue(v["companion_returned"]);self.assertFalse(v["primary_returned"] or v["endpoint_entered"] or v["physical"])
        self.assertEqual([c["to"] for c in v["calls"]],["mt7996_mmio_probe","mt76_alloc_device","mt76_npu_init","airoha_npu_get","airoha_npu_wlan_init_session","airoha_npu_wlan_init_memory"]+["airoha_npu_wlan_cmd_with_retry"]*6)
        for c in v["calls"]:
            self.assertTrue(c["target_matches"]);self.assertEqual((c["entry"],c["link"]),(v["functions"][c["to"]]["pc"],c["call_pc"]+4))
            f=v["functions"][c["caller"]];self.assertTrue(f["pc"]<=c["call_pc"]<f["pc"]+f["bytes"])
            if c["kind"]=="BL":self.assertEqual((c["word"]>>26,bl(c["call_pc"],c["word"])),(0x25,c["entry"]))
            else:self.assertEqual((c["kind"],c["word"]&0xfffffc1f,c["to"]),("BLR",0xd63f0000,"airoha_npu_wlan_init_session"))

    def test_platform_object_and_six_command_returns(self):
        v=get("PCI")["cohorts"]["child"];self.assertTrue(v["zero_radio_before_pci"])
        self.assertEqual([(x["owner"],x["width"],x["identity"]) for x in v["radio_object_writes"]],[("mt76_alloc_device",8,"primary-device")]*2)
        self.assertEqual([x["service"] for x in v["services"]],["__of_parse_phandle_with_args","of_find_device_by_node","device_link_add"])
        self.assertTrue(all(x["returned"] for x in v["services"]));x,=v["platform_field"]
        self.assertEqual((x["owner"],x["width"],x["object"]),("airoha_npu_get",8,"published-provider"));self.assertEqual(v["lookup_return"]["object"],x["object"])
        self.assertEqual([f["api"] for f in v["frames"]],OPS);self.assertEqual(len(v["discovery"]),1)
        prev=get("HOST_COMPLETION",W29)["cohorts"]["child"]
        for f,c,o in zip(v["frames"],v["commands"],prev,strict=True):
            self.assertEqual((c["status"],c["delays"],c["source_reads"],c["result"]),([7],10,0,0));self.assertTrue(c["replied"])
            self.assertEqual((c["link"],c["resume"],c["ret"],c["reply"]),(o["link"],o["resume"],o["real_return"][0],f["reply"]))
        self.assertEqual(v["inner_return"]["result"],0)

    def test_outer_stops_before_next_call(self):
        r=get("OUTER_BOUNDARY");self.assertEqual((r["pci"],r["effects"]),(sha(Q/"PCI.json"),sha(Q/"EFFECTS.json")));self.assertEqual(r["additional_requests"],0)
        self.assertEqual(r["cohorts"]["parent"],r["cohorts"]["child"]);v=r["cohorts"]["child"];a,=v["indirect"];p,=v["slot_reads"]
        self.assertEqual((v["slot_initial"],v["slot_writes"],p["object"],p["width"]),("provider-session",[],"provider-session",8))
        self.assertEqual((a["word"],a["register"],a["target"],a["receiver"]),(0xd63f0020,1,get("HOST")["functions"]["airoha_npu_wlan_init_session"]["pc"],"published-provider"))
        t=v["success_prefix"];first=get("PCI")["cohorts"]["child"]["inner_return"]["link"]
        self.assertEqual([x[0] for x in t],[first+4*i for i in range(4)]);self.assertEqual([x[1] for x in t],[0x2a0003f6,0x35fff980,0xaa1703e0,0x52800021])
        n=v["next_call"];self.assertEqual((n["pc"],bl(n["pc"],n["word"]),n["entered"],n["returned"],n["operation"]),(first+16,n["target"],False,False,"BIND"))

    def test_live_cutpoints_and_inherited_callbacks(self):
        r=get("EFFECTS");old=get("DELIVERY",W29)["cohorts"]["child"];b=get("PAIR")["build"];s=r["cohorts"]
        self.assertEqual(r["previous"],sha(W29/"DELIVERY.json"));self.assertEqual(len(r["register_capture"]),64)
        self.assertEqual(s["parent"]["sites"],s["child"]["sites"]);self.assertEqual(s["child"]["inherited_callbacks"],norm(old["requests"]))
        self.assertEqual(s["parent"]["routes"],[]);self.assertEqual([v[0] for v in s["child"]["routes"]],KEYS)
        for k,leaf,pc,link in s["child"]["routes"]:
            self.assertEqual((pc,link),(b["symbols"]["w30_"+leaf]["pc"],b["symbols"]["w30_"+k+"_route"]["pc"]+20))
        for k,side in s.items():
            for cuts in side["sites"].values():
                self.assertEqual(set(cuts),{"before","after"});self.assertEqual(cuts["before"]["sp"],cuts["after"]["sp"]);self.assertEqual(cuts["before"]["ra"],cuts["after"]["ra"])
            self.assertEqual(side["sites"]["second"]["after"],side["sites"]["third"]["before"]);self.assertEqual(side["sites"]["store"]["before"],side["sites"]["store"]["after"])
            self.assertEqual(side["clear_halfwords"],28672)

    def test_distinct_volatile_accesses_and_diagnostics(self):
        x=get("EFFECTS")["cohorts"];b=get("PAIR")["build"];self.assertEqual(x["parent"]["diagnostics"],x["child"]["diagnostics"])
        for side,row in x.items():
            self.assertEqual([(v["site"],v["op"],v["width"],v["value"]) for v in row["flag"]],[(k,"write" if k=="store" else "read",1,0) for k in KEYS[1:]])
            for v in row["flag"]:
                tag=b["replacement_sites"][v["site"]];self.assertEqual(v["pc"],tag["pc"] if side=="parent" else b["symbols"]["w30_"+tag["leaf"]]["pc"]+4)
            order=row["order"];self.assertLess(order.index("read:first"),order.index("diagnostic:force"));self.assertLess(order.index("diagnostic:force"),order.index("read:second"))
            band,=row["diagnostics"]["band0"];force,=row["diagnostics"]["force"]
            self.assertEqual((band["tail"],band["line"],band["resumed"]),(True,0x232b,0x8400ff94))
            self.assertEqual((force["tail"],force["argument"],force["resumed"]),(False,"false",0x8400db0a))
            for z in (band,force):self.assertEqual((z["link"],z["sink"],z["backend"]),(z["resumed"],0x840048f4,"modeled-logger"))

    def test_four_native_resource_results(self):
        r=get("RESOURCES");self.assertEqual(r["effects"],sha(Q/"EFFECTS.json"));self.assertFalse(r["physical_backing_known"] or r["physical"])
        self.assertEqual(set(r["native"]),{"txcheck","pkt","txpkt","ba"});self.assertEqual(r["exercised"],["parent","child"])
        for k,v in r["native"].items():
            self.assertEqual(len(v["body"]),64);self.assertTrue(v["entry"]<=v["store_pc"]<v["entry"]+v["bytes"])
            self.assertEqual(v["incoming"],get("WIRE",W29)["cohorts"]["child"][k]["value_digest"])
            self.assertEqual(v["stored"]==v["incoming"],k!="txcheck")
        self.assertEqual(r["native"]["txcheck"]["stored"],get("WAIT",W29)["cohorts"]["child"]["resident_value"])

    def test_isolated_true_false_and_repeated_writes(self):
        r=get("SCALAR_CASES");self.assertFalse(r["mailbox"] or r["device"] or r["field_writes_between_calls"]);self.assertEqual(r["programs_per_image"]*r["calls_per_program"],18)
        for a,b in zip(r["cohorts"]["parent"],r["cohorts"]["child"],strict=True):
            previous=a["initial"]
            for x,y in zip(a["rows"],b["rows"],strict=True):
                self.assertEqual((x["registers"],x["notice"],x["before"],x["after"]),(y["registers"],y["notice"],previous,y["after"]))
                if x["function"]=="force":
                    z=x["value"];self.assertEqual(x["notice"]["argument"],"true" if z else "false")
                    for row in (x,y):self.assertEqual([(e["op"],e["prior"],e["value"]) for e in row["accesses"]],[("write",previous,z)]+[("read",z,z)]*3)
                    previous=z
                else:self.assertEqual(x["accesses"],[]);self.assertEqual(x["notice"]["line"],0x232b)
                self.assertEqual(x["after"],previous)

    def test_separate_full_reset(self):
        r=get("BOOT");old=get("BOOT",W29)["cohorts"]["child"];self.assertTrue(r["fixture_producer"]);self.assertFalse(r["denial_cases_run"] or r["forced_ready"] or r["physical"])
        self.assertEqual(r["previous"],sha(W29/"BOOT.json"))
        for side,v in r["cohorts"].items():
            self.assertEqual(v["inherited_source"],old["source"]);self.assertEqual(v["source"],[] if side=="parent" else [[0,"w30_band_line"],[0,"w30_flag_store"]]+[[0,"w30_flag_read"]]*3)
            for k in set(old)-{"pre","source"}:self.assertEqual(v[k],old[k])
            self.assertEqual((v["ids"],v["limit_reads"],v["descriptor_events"]),(2048,2048,8192));self.assertEqual(v["samples"],[dict(parked=[1]*8,admission=0)]*2)

    def test_prior_sections_and_unmodified_ordering(self):
        r=get("ORDERING");prior=get("ORDERING",W29);self.assertEqual(r["previous"],sha(W29/"ORDERING.json"))
        self.assertEqual([r[k]-r["entry"] for k in ("first_fence","owner_store","second_fence")],[2,6,8]);self.assertEqual((r["body_bytes"],r["slice_bytes"]),(16,10))
        a,b=r["cohorts"]["parent"],r["cohorts"]["child"];self.assertEqual(a["prior_sections"],b["prior_sections"])
        self.assertEqual(a["prior_sections"][W29.name],{k:v["sha256"] for k,v in get("PAIR",W29)["build"]["sections"].items()})
        for k,v in prior["cohorts"]["child"]["prior_sections"].items():self.assertEqual(a["prior_sections"][k],v)
        self.assertEqual(len({v["ordered_body"] for v in r["cohorts"].values()}),1);f=get("PRODUCTION");self.assertEqual((f["lock"],f["components"],f["linked_tests"]),(sha(ROOT/"firmware/source-lock.json"),23,25));self.assertFalse(f["production_selected"])

    def test_final_direct_workers(self):
        w=get("WORKERS");t=get("QUALIFIED");c=get("CHECKS");self.assertEqual((w["route"],w["model"],w["effort"]),("https://api.openai.com/v1/responses","gpt-6.2-sol","max"))
        self.assertEqual(len(w["workers"]),12);self.assertEqual(set(t),set(c));self.assertEqual(set(c),set(w["workers"]));count=0
        for name,v in w["workers"].items():
            d=Q/"workers"/name;self.assertEqual({f.name:sha(f) for f in d.iterdir() if f.is_file()},v["files"])
            self.assertEqual(v["runs"][-1]["status"],"submitted");self.assertGreaterEqual(len(v["runs"]),2);count+=sum(z["completed"]+z["incomplete"] for z in v["runs"])
            self.assertTrue(c[name]["qualified"]);self.assertEqual(c[name]["actual_check"],sha(d/"actual.py"));self.assertEqual(t[name]["skipped"],0);self.assertGreater(t[name]["tests"],0)
        self.assertEqual(count,w["confirmed_responses"])


if __name__=="__main__":unittest.main()
