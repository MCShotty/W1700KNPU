"""Receipt, provenance and architecture checks for the source-owned CPU ID return."""
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
D=ROOT/"research/checkpoints/2026-12-05-npu-id-return"
W24=D.with_name("2026-12-05-npu-outer-service")
FW=ROOT/"firmware/npu/id-return"
CODE="f1ea9aed72bee4f767030946a6c186f931f7e63993d513aff55117c226d150a1"


def data(n,base=D):
    return json.loads((base/(n+".json")).read_bytes())


def sha(f):
    return sha256(f.read_bytes()).hexdigest()


class IDReturn(unittest.TestCase):
    def test_decode_store_before_retirement(self):
        spec=importlib.util.spec_from_file_location("put_store",D/"rv_access.py");m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        regs=lambda r:0xffffffc0+17*r
        for rs in range(8,16):
            for offset in range(0,128,4):
                word=(6<<13)|(((offset>>3)&7)<<10)|((rs-8)<<7)|(((offset>>2)&1)<<6)|(((offset>>6)&1)<<5)
                self.assertEqual(m.store_at(word,regs),((regs(rs)+offset)&0xffffffff,4))
        for width,f3 in ((2,1),(4,2)):
            for offset in (-2048,-64,0,124,2047):
                sign=offset&0xfff
                word=((sign>>5)<<25)|(5<<20)|(14<<15)|(f3<<12)|((sign&31)<<7)|0x23
                self.assertEqual(m.store_at(word,regs),((regs(14)+offset)&0xffffffff,width))
        self.assertIsNone(m.store_at(0x00002503,regs))

    def test_raw_link_scope_and_independent_assembly(self):
        b=data("PAIR")["build"];old=data("PAIR",W24)["build"]
        self.assertEqual((b["code"],b["parent"],b["parent_code"],b["parent_data"]),(CODE,sha(W24/"PAIR.json"),old["code"],old["data"]))
        self.assertEqual((b["manifest"],b["source_lock"]),(old["manifest"],sha(ROOT/"firmware/source-lock.json")))
        self.assertEqual(b["source"],{f.name:sha(f) for f in FW.iterdir() if f.is_file()})
        self.assertEqual(b["bus_header"],sha(ROOT/"firmware/npu/rx-startup/w19.h"))
        self.assertEqual({k:(v["pc"],v["bytes"]) for k,v in b["sections"].items()},
                         {".return_hook":(0x84004baa,4),".return_select":(0x84058c00,24),".return_text":(0x84058c18,78)})
        self.assertEqual(len(set(b["redigested_refusals"])),18)
        ref=data("REFERENCE")
        self.assertEqual((ref["source"],ref["linker"]),(sha(D/"workers/06-stationary-source/put_reference.S"),sha(D/"reference.ld")))
        self.assertEqual((ref["address"],ref["bytes"],ref["retained_bytes"],ref["changed_instruction"]),(0x84004b96,128,124,0x84004baa))
        self.assertEqual(ref["original"],"dde64ba2e73220c03622647b179a470b184004348a10c43fbee3690c97d664db")
        self.assertNotEqual(ref["original"],ref["candidate"])
        linked=data("LINKED")
        self.assertEqual((linked["pair"],linked["elf"]),(sha(D/"PAIR.json"),b["elf"]))
        self.assertEqual({k:(v["address"],v["bytes"]) for k,v in linked["ghidra"].items()},
                         {"w25_after_acquire":(0x84004baa,4),"w25_select":(0x84058c00,24),"w25_put_owned":(0x84058c18,78)})

    def test_bad_pairs_leave_loader_buffers_untouched(self):
        p=data("PAIR");s=data("LOADER");rows=s["cases"]
        self.assertEqual((s["pair"],s["previous"]),(sha(D/"PAIR.json"),sha(W24/"PAIR.json")))
        self.assertFalse(p["physical"] or p["production_selected"] or s["physical"])
        self.assertEqual(rows["candidate"],rows["repeated"])
        self.assertEqual(rows["candidate"]["copied"],CODE)
        self.assertEqual(rows["previous"]["copied"],p["build"]["parent_code"])
        good={k for k,r in rows.items() if r["measurements"]["result"]==0}
        self.assertEqual(good,{"candidate","previous","repeated"})
        bad=set(rows)-good
        self.assertEqual(bad,{"mixed-code","mixed-data","corrupt-data-payload","parent-code-new-data","new-code-parent-data"})
        for k in bad:
            m=rows[k]["measurements"]
            self.assertEqual((m["result"],m["requests"],m["copies"],m["io_reads"],m["io_writes"]),(-22,2,0,0,0))
            self.assertFalse(m["published"] or m["exposed"])
        self.assertEqual(len({rows[k]["copied"] for k in bad}),1)
        self.assertEqual(len({rows[k]["published_data"] for k in bad}),1)

    def test_real_put_and_true_tail_return(self):
        r=data("RETURN");self.assertEqual((r["child"],r["parent"],r["pair"]),(CODE,data("PAIR")["build"]["parent_code"],sha(D/"PAIR.json")))
        self.assertEqual((len(r["cases"]),r["modeled_callees"],r["engine_retirement_observed"]),(24,[],False))
        for key,x in r["cases"].items():
            with self.subTest(key=key):
                s=x["fixture"];parent=x["parent"];child=x["child"]
                self.assertEqual((parent["ordered"],parent["state"],parent["return_word"]),(child["ordered"],child["state"],0))
                self.assertEqual((child["identity_visits"],child["return_word"],parent["identity_visits"]),(2,0,2))
                self.assertEqual([v[0] for v in child["marks"]],["public","acquire","acquire-return","select","source","source-return","epilogue","release","caller"])
                marks={e[0]:e for e in child["marks"]}
                self.assertEqual((marks["acquire"][2],marks["acquire-return"][4],marks["source"][2]),(0x84004baa,0,0x84058c0c))
                self.assertEqual(marks["release"][2:4],marks["public"][2:4])
                self.assertEqual(x["returned_id"],x["raw"]&0xffff)
                self.assertEqual((x["next_producer"],x["consumer"]),((x["old_slot"]+1)%s["limit"],s["consumer"]))
                self.assertEqual(x["total"],(s["total"]+1)&0xffffffff)
                self.assertEqual(x["stats"],(s["stat"]+1)&0xffffffff if s["stats"] else None)
                self.assertEqual([v[1] for v in x["written"]],[4,2,4,2]+([4] if s["stats"] else [])+[4])

    def test_serial_cpu_ownership_and_lagged_slot(self):
        c=data("CHAIN");self.assertFalse(c["physical"] or c["simultaneous_harts"] or c["engine_owned_ids"])
        self.assertEqual((len(c["cases"]),sum(len(s["steps"]) for s in c["cases"].values())),(16,476))
        for name,row in c["cases"].items():
            pool=row["final_resident"];cpu=row["final_cpu_owned"]
            self.assertEqual(sorted(pool+cpu),list(range(row["limit"])))
            self.assertEqual(len(pool),row["steps"][-1][6]+1)
            if name.endswith(":empty-wrap"):
                self.assertEqual(row["initial_resident"],[0])
                self.assertEqual(row["pops"][:4],[0xffffffff,0,0xffffffff,1])
                self.assertEqual(row["puts"][0],1)
            if name.endswith(":long"):self.assertEqual(len(row["steps"]),96)
            for op,token,old_c,old_p,cursor,producer,available,event_digest in row["steps"]:
                self.assertEqual(available,(producer-cursor-1)%row["limit"])
                self.assertEqual(len(event_digest),64)
                self.assertEqual((producer,cursor),(((old_p+1)%row["limit"] if op=="put" else old_p),
                                                   ((old_c+1)%row["limit"] if op=="pop" and token!=0xffffffff else old_c)))

    def test_full_size_and_counter_wrap(self):
        r=data("LARGE_POOL");self.assertEqual((r["pair"],r["primary_table_entries"],len(r["cases"])),(sha(D/"PAIR.json"),16384,8))
        for k,v in r["cases"].items():
            self.assertEqual((v["id"],v["total"],v["table_storage_bytes"]),(16383,0,0x9000))
            self.assertEqual((v["old_slot"],v["next"]),(16383,0) if ":last:" in k else (16382,16383))
            self.assertEqual(v["stats"],0 if v["stats_present"] else 0xffffffff)

    def test_prefix_does_not_claim_status_or_completion(self):
        r=data("PREFIX");self.assertEqual((len(r["cases"]),r["guest_memory_injected_after_entry"]),(26,False))
        for name,x in r["cases"].items():
            stage=x["stage"];with_stats=name.split(":")[1]=="1"
            writes=["table","count","cursor"]+(["stat"] if with_stats else [])+["release"]
            self.assertEqual(x["writes"],[] if stage=="status" else writes if stage=="caller" else writes[:writes.index(stage)])
            self.assertEqual(x["status_reads"],int(stage!="status"));self.assertFalse(x["returned"])
            if stage=="status":self.assertEqual((x["parent_pc"],x["child_pc"]),(0x840064f4,0x840064f4))

    def test_cold_probes_and_actual_outer_continuity(self):
        b=data("BOOT");prev=data("BOOT",W24)["cohorts"]["child"]
        self.assertEqual((b["pair"],b["previous"]),(sha(D/"PAIR.json"),sha(W24/"BOOT.json")))
        self.assertFalse(b["forced_ready"] or b["observer_writes"] or b["physical"])
        for name,row in b["cohorts"].items():
            self.assertEqual(row["pre"]["code"]["sha256"],CODE if name=="child" else data("PAIR")["build"]["parent_code"])
            self.assertEqual((row["allocated_id_count"],row["descriptor_count"],row["terminal_pcs"]["2"]),(2048,8192,0x840400b2))
            for k in ("l2","pop_port_trace","descriptor_events","parked_samples","terminal_pcs"):self.assertEqual(row[k],prev[k])
            for key,value in row["observed_sites"].items():
                self.assertEqual(value,sum(by[key] for by in row["site_counts_per_hart"].values()))
            for k in ("id_return_public","id_return_patch","id_return_epilogue","id_return_window","outer_c"):
                self.assertEqual(row["observed_sites"][k],0)
            self.assertEqual([row["observed_sites"][k] for k in ("native_acquire","native_release","hart_id_leaf")],[7,7,1629])
        con=data("CONTINUITY");old=data("SERVICE",W24)["cases"]
        self.assertEqual(con["baseline"],sha(W24/"SERVICE.json"))
        self.assertEqual((len(con["cases"]),set(con["cases"])),(29,set(old)))
        for name,row in con["cases"].items():
            self.assertEqual((row["ordered"],row["events"],row["put_entries"],row["calls"]),
                             (old[name]["ordered"],old[name]["event_count"],0,old[name]["calls"]["child"]))

    def test_ordering_and_production_stay_separate(self):
        x=data("ORDERING");self.assertEqual(x["prior"],sha(W24/"ORDERING.json"))
        self.assertEqual(x["cohorts"]["child"]["code"],CODE)
        self.assertEqual(len({v["fence_body"] for v in x["cohorts"].values()}),1)
        self.assertEqual((x["first_fence"],x["owner_store"],x["second_fence"]),(0x8405402e,0x84054032,0x84054034))
        v=data("PRODUCTION")
        self.assertFalse(v["production_selected"] or v["physical"])
        self.assertEqual((v["component_count"],v["linked_image_tests"],v["raw"]),(23,25,data("PRODUCTION",W24)["raw"]))

    def test_twelve_finished_workers_and_real_input_checks(self):
        r=data("WORKERS");qa=data("QUALIFIED");checks=data("CHECKS")
        self.assertEqual((r["model"],r["effort"],r["route"]),("gpt-6.2-sol","max","https://api.openai.com/v1/responses"))
        self.assertEqual((len(r["workers"]),set(r["workers"])),(12,set(qa)))
        self.assertEqual(sum(v["tests"] for v in qa.values()),191)
        self.assertFalse(any(v["skipped"] for v in qa.values()))
        responses=0
        for role,v in r["workers"].items():
            self.assertEqual(v["runs"][-1]["status"],"submitted")
            responses+=sum(run["completed"]+run["incomplete"] for run in v["runs"])
            self.assertEqual(set(v["files"]),{f.name for f in (D/"workers"/role).iterdir() if f.is_file()})
            for name,pin in v["files"].items():
                self.assertEqual((v["integrated"][name],sha(D/"workers"/role/name)),(pin,pin))
        self.assertEqual((r["confirmed_responses"],responses),(181,181))
        c=checks["results"];self.assertEqual(len(c),12)
        self.assertEqual((c["queue"]["transactions_per_image"],c["assembly"]["instructions"],c["prefix"]["paired_prefixes"]),(476,42,26))
        self.assertEqual(c["accounting"]["totals"]["different_raw_bytes"],98)
        self.assertEqual((c["callers"]["consumer"]["route"],c["callers"]["consumer"]["edge"]["target"],c["callers"]["via_listed_sites"]),
                         ("redirect","0x84052800",False))
        self.assertEqual((c["continuity"]["matched_cases"],c["continuity"]["observed_put_entries"]["w25_child"]),(29,0))
        self.assertEqual(set(c["loader"]["accepted"]),{"candidate","previous","repeated"})
        self.assertEqual((len(c["loader"]["refused"]),len(c["loader"]["row_json_checked"]),len(c["loader"]["snapshots_checked"])),(5,8,32))
        self.assertTrue(c["loader"]["one_bit_corruption_checked"])
