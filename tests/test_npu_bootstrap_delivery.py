"""Portable checks of the pinned W29 software delivery evidence, without private binaries or a board."""
import hashlib
import json
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
Q=ROOT/"research/checkpoints/2026-12-05-npu-bootstrap-delivery"
W28=Q.with_name("2026-12-05-npu-pool-setup")
W26=Q.with_name("2026-12-05-npu-pool-init")
FW=ROOT/"firmware/npu/bootstrap-delivery"
CODE="b1db7bdaff2a5ebbee1f2fde60571fc1030878cd58df1eb3d50c1025be177713"
NAMES=("band0","txcheck","pkt","txpkt","ba","force")
OPS=(18,32,8,23,7,12)
WIDTH=(1,4,4,4,4,1)
SIZE=(20,48,18,18,18,20)
def get(k,where=Q):return json.loads((where/(k+".json")).read_bytes())
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()


class BootstrapDelivery(unittest.TestCase):
    def test_pair_and_independently_assembled_native_wrappers(self):
        r=get("PAIR");b=r["build"];s=get("SOURCE")
        self.assertFalse(r["physical"] or r["production_selected"])
        self.assertEqual((b["parent"],b["parent_code"],b["code"]),(sha(W28/"PAIR.json"),get("PAIR",W28)["build"]["code"],CODE))
        self.assertEqual({f.name:sha(f) for f in FW.iterdir() if f.is_file()},b["source"])
        self.assertEqual((len(b["redigested_refusals"]),len(set(b["redigested_refusals"])),b["different_code_bytes"]),(27,27,147))
        self.assertEqual(s["pair"],sha(Q/"PAIR.json"));self.assertEqual((s["candidate_elf"],s["reference_elf"]),(b["elf"],b["reference_elf"]))
        self.assertEqual([s["wrappers"][k]["bytes"] for k in NAMES],list(SIZE))
        for k in NAMES:
            x=s["wrappers"][k];sec=b["sections"][".cb_"+k]
            self.assertEqual((x["pc"],x["candidate"],x["original"]),(sec["pc"],sec["sha256"],b["original"][".cb_"+k]))
        self.assertEqual(sum(x["replacement_bytes"] for x in s["wrappers"].values()),26)
        self.assertEqual(sum(x["different_bytes"] for x in s["wrappers"].values()),25)
        self.assertEqual([b["sections"][k]["bytes"] for k in (".cb_routes",".cb_text")],[132,10])
        role,=(Q/"workers").glob("02-*");self.assertEqual((sha(role/"reference.S"),sha(role/"reference.ld")),(s["source"],s["linker"]))

    def test_linked_symbols_and_reachable_extents(self):
        b=get("PAIR")["build"];r=get("LINKED")
        self.assertEqual(r["elf"],b["elf"]);self.assertEqual(set(r["symbols"]),set(b["symbols"]));self.assertEqual(len(r["symbols"]),14)
        for k,v in r["symbols"].items():
            self.assertEqual((v["pc"],v["elf_bytes"]),(b["symbols"][k]["pc"],b["symbols"][k]["bytes"]))
            self.assertEqual(v["analyzed_bytes"],4 if k in {"w29_"+n for n in NAMES if n!="txcheck"} else v["elf_bytes"])
            self.assertTrue(v["evidence"]);self.assertEqual(len(v["assembly"]),64)

    def test_loader_copies_and_pre_copy_refusals(self):
        a=get("LOADER_OBS");b=get("LOADER");pair=get("PAIR")
        self.assertEqual(set(a["cases"]),set(b["cases"]));self.assertEqual(len(a["cases"]),8)
        for name,c in a["cases"].items():
            m=c["measurements"];base=b["cases"][name];self.assertEqual(base,{k:c[k] for k in base})
            self.assertEqual(len(c["lengths"]),6)
            if name in ("previous","candidate","repeated"):
                code=get("PAIR",W28)["build"]["code"] if name=="previous" else CODE
                self.assertEqual((m["result"],m["copies"],m["published"],c["copied"],c["input_code"]),(0,2,True,code,code))
                self.assertNotEqual(c["input_data"],c["published_data"])
            else:
                self.assertEqual((m["result"],m["copies"],m["published"],m["exposed"],m["io_writes"]),(-22,0,False,False,0))
                self.assertEqual((c["before_code"],c["before_data"]),(c["copied"],c["published_data"]))
        self.assertEqual(a["cases"]["candidate"]["published_data"],pair["loader"]["rows"]["candidate"]["runtime_data"])
        self.assertFalse(a["physical"] or a["production_selected"])

    def test_compiled_provider_calls_and_returns(self):
        d=get("DELIVERY");r=get("PROVIDER");self.assertEqual(r["delivery"],sha(Q/"DELIVERY.json"))
        h=d["cohorts"]["child"]["host"];self.assertEqual(h,d["cohorts"]["parent"]["host"])
        self.assertEqual(h["host_entry"],"airoha_npu_wlan_init_session");self.assertTrue(h["simulated_kernel_services"])
        self.assertFalse(h["mt76_probe_executed"] or h["outer_probe_returned"] or h["endpoint_entered"] or d["fixture_sequence_sent"])
        self.assertEqual([v[0] for v in h["entries"]],[h["host_entry"],"airoha_npu_wlan_init_memory"]+["airoha_npu_wlan_cmd_with_retry"]*6)
        c=h["provider_call"];bl=c["call_word"];pc=c["call_pc"];target=h["functions"]["airoha_npu_wlan_init_memory"]["pc"]
        self.assertEqual((bl>>26,pc+4,pc+((((bl&0x3ffffff)^0x2000000)-0x2000000)<<2)),(0x25,c["link"],target))
        self.assertEqual(h["provider_ret"],["airoha_npu_wlan_init_memory",r["provider_ret_pc"],c["link"],c["sp"],0])
        self.assertEqual(h["caller_resume"],[c["link"],c["link"],c["sp"],0])
        self.assertEqual([x["request"] for x in h["frames"]],r["earlier_frame_digests"]);self.assertEqual(r["command_entries"],6)
        self.assertEqual(len(h["discovery"]),1);self.assertEqual(r["module"],h["module_pins"]["airoha_npu.ko"])

    def test_compiled_linux_status_and_real_command_returns(self):
        x=get("HOST_COMPLETION");joined=get("DELIVERY");self.assertEqual(x["delivery"],sha(Q/"DELIVERY.json"));self.assertEqual(x["provider"],sha(Q/"PROVIDER.json"))
        self.assertFalse(x["physical"] or x["new_messages"] or x["includes_modeled_kernel_memcpy"])
        self.assertEqual(x["cohorts"]["parent"],x["cohorts"]["child"])
        for side,rows in x["cohorts"].items():
            h=joined["cohorts"][side]["host"];self.assertEqual([v["api"] for v in rows],list(OPS))
            self.assertEqual([v["link"] for v in rows],[0x12003aac]+[0x12003adc]*4+[0x12003afc])
            for v,frame,entry in zip(rows,h["frames"],h["entries"][2:],strict=True):
                self.assertEqual(v["events"],["bus-return","regmap-status","command-ret","caller-resume"])
                self.assertEqual((v["post_reply_flag_reads"],v["post_reply_source_reads"],v["delay_entries"]),([7],[],10))
                self.assertEqual((v["bus_reply"],v["resume"],v["sp"]),(frame["reply"],entry[2],entry[3]))
                self.assertEqual(v["real_return"],[0x120037cc,entry[2],entry[3],0])

    def test_six_end_to_end_messages_reach_selected_table(self):
        d=get("DELIVERY");r=get("WIRE");self.assertEqual(r["sequence"],list(OPS));self.assertEqual(r["packet_capture"],d["packet_capture"])
        for side,row in d["cohorts"].items():
            self.assertEqual([v["api"] for v in row["requests"]],list(OPS))
            for i,(msg,host) in enumerate(zip(row["requests"],row["host"]["frames"],strict=True)):
                k=NAMES[i];w=r["cohorts"][side][k];self.assertEqual(w["request"],w["reply"])
                self.assertEqual([msg["request"],msg["snapshot"],msg["reply"],host["request"],host["reply"]],[w["request"]]*5)
                self.assertEqual((w["serial"],w["bytes"],w["flags"],w["width"]),(2+i,12,7,WIDTH[i]))
                self.assertEqual(row["table"][k],{"initial":"wrapper","writes":[]})
                ev=msg["events"];labels=[v[0] for v in ev];table=ev[labels.index("table-read")];dispatch=msg["dispatch"]
                self.assertEqual(table[2],dispatch["target"]);self.assertLess(labels.index("table-read"),labels.index("dispatch"))
                self.assertEqual(labels[-4:],["binding-link","npu_bootstrap_finish","reply-store","mailbox-return"])
                self.assertEqual(ev[-2][2:],[4,7]);self.assertEqual(labels.count("C-reader"),int(side=="child"))
                self.assertEqual(msg["loads"],[{"width":WIDTH[i],"offset":8,"pc":w["load_pc"],"value_sha256":w["value_digest"]}])
        self.assertFalse(d["physical"] or d["observer_writes"])

    def test_full_register_vectors_at_true_native_boundaries(self):
        d=get("DELIVERY");a=get("ABI");self.assertEqual(a["cohorts"]["parent"],a["cohorts"]["child"]);self.assertEqual(a["register_capture"],d["register_capture"])
        self.assertEqual((a["complete_vectors_per_image"],len(a["cuts"])),(30,5))
        for side,row in d["cohorts"].items():
            for msg in row["requests"]:
                k=msg["name"];g=msg["cuts"];v=a["cohorts"][side][k]
                self.assertEqual(v["cuts"],{i:j["gpr"] for i,j in g.items()});self.assertEqual(v["dispatch_pc"]+2,v["link"])
                self.assertEqual(msg["dispatch"]["word"]&0xf07f,0x9002)
                self.assertEqual((v["implementation_ra"],v["link"]),(g["implementation"]["ra"],g["wrapper"]["ra"]))
                self.assertEqual(g["wrapper-ret"],g["binding-link"]);self.assertEqual(g["binding-link"]["sp"],g["wrapper"]["sp"])
                self.assertEqual((v["handled"],msg["ret_target"],g["implementation-link"]["ra"]),(1,v["link"],v["implementation_ra"]))

    def test_txcheck_guest_and_host_replies_are_distinct(self):
        r=get("WAIT");self.assertEqual(r["cohorts"]["parent"],r["cohorts"]["child"])
        d=r["cohorts"]["child"];e=d["events"]
        self.assertEqual([v[0] for v in e],["submit","store","guest-reply","mailbox-return","wait","builder-read","reply"])
        self.assertEqual((e[1][1],e[4][2],e[5][1],e[6][1:]),(0x8400e320,100,0x84004f16,[32,3]))
        self.assertEqual(e[1][2],e[5][2]);self.assertEqual(d["resident_value"],e[1][2]);self.assertNotEqual(d["setter_input"],d["resident_value"])
        self.assertEqual([x[1:] for x in d["diagnostic"]],[[0x8400fba0,0x8400fba4],[0x8400fba4,0x8400fba4]])
        self.assertEqual(d["clear_halfwords"],28672);self.assertFalse(r["source_registration_observed"] or r["device_retirement"])

    def test_separate_nominal_full_reset(self):
        r=get("BOOT");self.assertEqual(r["previous"],sha(W28/"BOOT.json"));self.assertTrue(r["fixture_producer"])
        self.assertFalse(r["forced_ready"] or r["physical"] or r["denial_cases_run"])
        a,b=r["cohorts"]["parent"],r["cohorts"]["child"];proj=lambda x:{k:v for k,v in x.items() if k not in ("source","pre")}
        self.assertEqual(proj(a),proj(b));self.assertEqual(a["source"],[])
        self.assertEqual([x[1] for x in b["source"]],["w29_read_byte"]+["w29_read_word"]*4+["w29_read_byte"])
        self.assertEqual((b["ids"],b["limit_reads"],b["descriptor_events"]),(2048,2048,8192))
        self.assertEqual(b["descriptor_hash"],get("BOOT",W26)["cohorts"]["child"]["descriptor_events"])
        self.assertEqual(b["samples"],[{"admission":0,"parked":[1]*8}]*2)
        self.assertEqual(b["terminal"],get("BOOT",W28)["cohorts"]["child"]["terminal_pcs"])

    def test_retained_rx_order_and_unchanged_shipping(self):
        r=get("ORDERING");p=get("PRODUCTION");self.assertEqual(r["previous"],sha(W28/"ORDERING.json"))
        self.assertEqual((r["body_bytes"],r["slice_bytes"]),(16,10))
        self.assertEqual([r[k]-r["entry"] for k in ("first_fence","owner_store","second_fence")],[2,6,8])
        sides=r["cohorts"];self.assertEqual(len({v["ordered_body"] for v in sides.values()}),1)
        self.assertEqual(sides["parent"]["prior_sections"],sides["child"]["prior_sections"]);self.assertEqual(len(sides["child"]["prior_sections"]),4)
        self.assertEqual(p["lock"],sha(ROOT/"firmware/source-lock.json"));self.assertEqual((p["components"],p["linked_tests"]),(23,25))
        self.assertEqual(p["raw"],get("PRODUCTION",W28)["raw"]);self.assertFalse(p["production_selected"] or p["physical"])

    def test_exact_model_and_all_twelve_completed_submissions(self):
        w=get("WORKERS");q=get("QUALIFIED");c=get("CHECKS")
        self.assertEqual((w["route"],w["model"],w["effort"]),("https://api.openai.com/v1/responses","gpt-6.2-sol","max"))
        self.assertEqual(len(w["workers"]),12);self.assertEqual(set(q),set(c));self.assertEqual(set(q),set(w["workers"]))
        total=0
        for name,row in w["workers"].items():
            history=row["runs"];self.assertEqual(history[-1]["status"],"submitted");self.assertGreaterEqual(len(history),2)
            if name.startswith(("06-","12-")):
                self.assertEqual(history[0]["status"],"failed");self.assertGreater(history[0]["incomplete"],0);self.assertTrue(any(h["status"]=="submitted" for h in history[1:]))
            total+=sum(h["incomplete"]+h["completed"] for h in history)
            role=Q/"workers"/name
            self.assertEqual(row["files"],{f.name:sha(f) for f in role.iterdir() if f.is_file()})
            if name.startswith(("04-","12-")):
                self.assertTrue({"command_returns.py","test_command_returns.py"}.issubset(row["files"]))
            self.assertEqual(q[name]["skipped"],0);self.assertGreater(q[name]["tests"],0);self.assertTrue(c[name]["qualified"])
            self.assertEqual(c[name]["actual_check"],sha(role/"actual.py"))
        self.assertEqual(w["confirmed_responses"],total)


if __name__=="__main__":unittest.main()
