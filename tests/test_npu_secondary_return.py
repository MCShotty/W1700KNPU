"""Public, image-independent checks on measured W27 firmware and genuine guest histories."""
import hashlib
import json
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
Q = ROOT / "research/checkpoints/2026-12-05-npu-secondary-return"
W26 = Q.with_name("2026-12-05-npu-pool-init")
GP, N = 0x3e9013a8, 0x4000
PROD, COUNT, ST = GP+0x7d8, GP+0x7e4, 0x3e904018
RAW = "6114c8d663a9a7269f5bbbb4b0b4ab2b8bba568954669105448c647bf3041f71"


def read(k,d=Q):return json.loads((d/(k+".json")).read_bytes())
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def norm(z):return hashlib.sha256(json.dumps(z,sort_keys=True,separators=(",",":")).encode()).hexdigest()
def ids_hash(v):return hashlib.sha256(b"".join(struct.pack("<H",x) for x in v)).hexdigest()


class SecondaryReturn(unittest.TestCase):
    def test_pair_and_native_reference(self):
        p=read("PAIR");b=p["build"]
        self.assertEqual((b["code"],b["parent"],b["parent_code"]),(RAW,sha(W26/"PAIR.json"),read("PAIR",W26)["build"]["code"]))
        self.assertFalse(p["physical"] or p["production_selected"])
        for f,h in b["source"].items():self.assertEqual(sha(ROOT/"firmware/npu/secondary-return"/f),h)
        self.assertEqual(sha(ROOT/"firmware/npu/rx-startup/w19.h"),b["bus_header"])
        self.assertEqual([(v["pc"],v["bytes"]) for v in b["sections"].values()],[(0x84004d22,4),(0x84059800,28),(0x8405981c,56)])
        self.assertEqual((b["different_code_bytes"],b["preserved_native_mask"]),(82,0x84004d5a))
        self.assertEqual(len(set(b["redigested_refusals"])),18)
        ref=read("SOURCE");role=Q/"workers/02-source-reference"
        self.assertEqual((ref["entry"],ref["bytes"],ref["instructions"],ref["unchanged_outside_word"]),(0x84004d0e,114,39,110))
        self.assertEqual((ref["source"],ref["linker"]),(sha(role/"put_reference.S"),sha(role/"put_reference.ld")))
        link=read("LINKED");self.assertEqual(link["elf"],b["elf"])
        self.assertEqual({k:(v["pc"],v["bytes"]) for k,v in link["ghidra"].items()},
                         {v["symbol"]:(v["pc"],v["bytes"]) for v in b["sections"].values()})

    def test_loader_generations_and_full_guarded_buffers(self):
        traced=read("LOADER_OBS");plain=read("LOADER");b=read("PAIR")["build"]
        self.assertEqual((traced["schema"],traced["previous"],traced["pair"]),("w27-loader-v1",sha(W26/"PAIR.json"),sha(Q/"PAIR.json")))
        self.assertEqual(set(traced["cases"]),set(plain["cases"]));self.assertEqual(len(traced["cases"]),8)
        self.assertEqual(len({v["run_id"] for v in traced["cases"].values()}),8)
        for label,row in traced["cases"].items():
            m=row["measurements"];other=plain["cases"][label]
            self.assertEqual(m,other["measurements"])
            for k in ("input_code","input_data","copied","published_data"):self.assertEqual(row[k],other[k])
            for src,before,after in (("input_code","before_code","copied"),("input_data","before_data","published_data")):
                size=row["lengths"][src];self.assertEqual([row["lengths"][before],row["lengths"][after]],[size]*2)
                self.assertEqual(row[before],hashlib.sha256(b"\xa5"*size).hexdigest())
            if label in ("candidate","previous","repeated"):
                self.assertEqual((m["result"],m["copies"],row["input_code"],row["copied"]),(0,2,b["parent_code"] if label=="previous" else RAW,row["input_code"]))
                self.assertNotEqual(row["published_data"],row["input_data"])
            else:
                self.assertEqual([m[k] for k in ("result","copies","io_reads","io_writes")],[-22,0,0,0])
                self.assertEqual([row["copied"],row["published_data"]],[row["before_code"],row["before_data"]])

    def test_real_caller_prefixes(self):
        r=read("CALLERS");e=r["edges"];self.assertEqual(len(e),19)
        self.assertEqual([x["pc"] for x in e if x["target"]==0x84004d80],
                         [0x8400b100,0x8400b4e0,0x8400b766,0x8400b894,0x8400bda2,0x8400beb4])
        for x in e:
            w=int.from_bytes(bytes.fromhex(x["word"]),"little")
            val=((w>>31)<<20)|(((w>>12)&255)<<12)|(((w>>20)&1)<<11)|(((w>>21)&1023)<<1)
            self.assertEqual(((w&127),((w>>7)&31),x["pc"]+((val^0x100000)-0x100000)),(0x6f,x["rd"],x["target"]))
        self.assertEqual([(x["pc"],x["span"]) for x in r["existing_hooks"]],[(0x84004d80,6),(0x84004d92,4)])
        cases=r["public_arrivals"];self.assertEqual(len(cases),6)
        self.assertEqual({x["entry"] for x in cases.values()},{0x8400bd96,0x8400bea8})
        for row in cases.values():
            self.assertEqual((row["arrival"]["public"],row["arrival"]["link"],row["arrival"]["sp_delta"]),(0x84004d80,row["site"]+4,-16))
            self.assertEqual(row["caller_pcs"],list(range(row["entry"],row["site"]+2,2)))
            self.assertEqual((row["public_instructions_executed"],row["issued_ids"],row["index_read_width"]),(0,0,4))

    def test_cold_reachability_and_old_builder(self):
        r=read("BOOT");old=read("BOOT",W26);cap=read("CAPACITY",W26)
        self.assertFalse(r["physical"] or r["observer_writes"]);self.assertEqual(r["previous"],sha(W26/"BOOT.json"))
        self.assertEqual(r["caller_evidence"],sha(Q/"CALLERS.json"))
        for side,v in r["cohorts"].items():
            self.assertEqual(v["pre"]["code"]["sha256"],RAW if side=="child" else read("PAIR")["build"]["parent_code"])
            self.assertEqual((v["allocated_ids"],v["descriptor_effects"],v["park"]),(2048,8192,{"admission":0,"parked":[1]*8}))
            self.assertEqual(v["inherited_cohort"],norm({k:x for k,x in old["cohorts"]["child"].items() if k!="pre"}))
            self.assertEqual(v["builder"],norm(old["initializer"]["child"]));self.assertEqual(v["capacity"],norm(cap["cohorts"]["child"]))
            self.assertEqual({k:n for k,n in v["visits"].items() if n},{"caller-8400cb0e":1,"caller-8400e3fc":1})
            self.assertEqual([x[:2] for x in v["first"]],[[3,"caller-8400e3fc"],[5,"caller-8400cb0e"]])
            self.assertTrue(all(v["visits"][k]==0 for k in ("secondary_put","secondary_pop","secondary_C","secondary_select")))

    def test_single_returns(self):
        r=read("RETURN");self.assertEqual(r["capacity"],{"regular":28672,"secondary":N})
        self.assertEqual((len(r["cases"]),r["device_owned_ids"],r["modeled_callees"]),(24,0,[]))
        for x in r["cases"].values():
            self.assertEqual([k[1] for k in x["marks"]],["public","acquire","acquired","release","returned"])
            self.assertEqual((x["parent_source"],x["child_source"]),([],[["S",0x8405981c,0x8405980c]]))
            self.assertEqual(x["ordered"],norm(x["events"]));self.assertEqual(x["halts"],[None,None])
            small=(0x46280000 if x["placement"] else 0x46240000);reg=hex(0x46240000 if x["placement"] else 0x46280000)
            self.assertEqual(x["before"][reg],x["after"][reg])
            slot=x["old_slot"];writes=[z for z in x["events"] if z[0]=="w"][1:-1]
            self.assertEqual([z[1] for z in writes],[small+256+2*slot,COUNT]+([ST] if x["statistics"] else [])+[PROD])
            self.assertEqual([z[2] for z in writes],[2,4]+([4] if x["statistics"] else [])+[2])
            self.assertEqual((writes[0][3],writes[-1][3]),(x["held_id"],(slot+1)%N))
            self.assertEqual(x["final_secondary"][:3],[writes[-1][3],writes[1][3],x["held_id"]])
            self.assertEqual(x["returns"],[{"events":len(x["events"]),"regions":x["after"]}])

    def test_matched_passive_prefixes(self):
        r=read("PREFIX");refs=read("PREFIX_FULL")
        self.assertFalse(refs["resumed"]);self.assertEqual(refs["prefix"],sha(Q/"PREFIX.json"))
        self.assertEqual((len(r["cases"]),len(refs["controls"])),(12,2))
        for name,row in r["cases"].items():
            h,stop=name.split(":");full=refs["controls"][h];cut=full["cuts"][stop];n=cut["events"]
            self.assertEqual((row["before"],row["program"],row["returns"]),(full["before"],full["program"],[]))
            for side,halt in zip(("parent","child"),row["halts"]):
                self.assertEqual(halt,full[side][n][0]);self.assertEqual(full[side][n],cut[side+"_next"])
                self.assertEqual(row["events"],[e[1:] for e in full[side][:n]])
            if stop=="status":self.assertEqual(len(row["events"]),2)
            if stop=="cursor":self.assertEqual(full["child"][n][0],0x84004d6e)

    def test_same_guest_composition(self):
        cases=read("DUAL")["cases"];self.assertEqual(len(cases),12)
        for name,x in cases.items():
            h,sw,order=name.split(":");other=cases[f"{h}:{sw}:{order[::-1]}"]
            self.assertEqual(x["after"],other["after"]);self.assertEqual(x["before"],other["before"])
            self.assertNotEqual(x["returns"][0],other["returns"][0])
            self.assertEqual([s[0] for s in x["child_source"]],list(order))
            self.assertEqual([s[0] for s in x["parent_source"]],["R"])
            self.assertEqual(x["returns"][-1]["regions"],x["after"])
            changed=hex(0x46280000 if x["placement"] else 0x46240000);regular=hex(0x46240000 if x["placement"] else 0x46280000)
            mid=x["returns"][0]["regions"];second=regular if order=="SR" else changed
            self.assertEqual(mid[second],x["before"][second]);self.assertNotEqual(mid[second],x["after"][second])

    def test_continuous_inventory_through_wrap(self):
        r=read("SERIES");self.assertEqual((len(r["cases"]),r["public_returns_per_image"]),(8,608))
        for k,x in r["cases"].items():
            n=x["returned"];tickets=[(N-1+257*i)%N for i in range(n)]
            if x["reversed"]:tickets.reverse()
            held=set(tickets);initial=[(71+31*i)%N for i in range(N) if (71+31*i)%N not in held]
            self.assertEqual((x["input_ids"],x["final_arc"],x["held_back"]),(ids_hash(tickets),ids_hash(initial+tickets),tickets[-1]),k)
            self.assertEqual((x["resident_before"],x["resident_after"],x["readable_after"],x["wraps"]),(N-n,N,N-1,1))
            self.assertEqual(x["images"]["parent"]["c_body_entries"],0)
            self.assertEqual(x["images"]["child"]["c_body_entries"],n)
            self.assertEqual(x["images"]["parent"]["actual_returns"],n)
            self.assertEqual(x["images"]["parent"]["program"],x["images"]["child"]["program"])
            self.assertEqual(x["last"][:2],[(x["old_slot"]+n)%N,(0xfffffff0+n)&0xffffffff])

    def test_real_inputs_and_production(self):
        inputs=read("HISTORIES");self.assertEqual(inputs["cases"],{"return":24,"prefix":12,"dual":12})
        self.assertEqual(inputs["distinct_buffers"],59);self.assertGreater(inputs["buffer_bytes"],1<<20)
        prod=read("PRODUCTION");self.assertEqual((prod["components"],prod["linked_tests"]),(23,25))
        self.assertEqual(prod["raw"],read("PRODUCTION",W26)["raw"]);self.assertFalse(prod["physical"] or prod["production_selected"])
        r=read("ORDERING");self.assertEqual(len({x["fence_body"] for x in r["cohorts"].values()}),1)
        self.assertEqual(r["cohorts"]["child"]["code"],RAW)
        self.assertLess(r["first_fence"],r["owner_store"]);self.assertLess(r["owner_store"],r["second_fence"])

    def test_direct_worker_sources_and_reviews(self):
        w=read("WORKERS");qual=read("QUALIFIED");r=read("CHECKS")
        self.assertEqual((w["route"],w["model"],w["effort"]),("https://api.openai.com/v1/responses","gpt-6.2-sol","max"))
        self.assertEqual([r["workers"],r["pair"],r["history"]],[sha(Q/f) for f in ("WORKERS.json","PAIR.json","HISTORIES.json")])
        self.assertEqual(set(w["workers"]),set(qual));self.assertEqual(set(qual),set(r["checks"]))
        self.assertEqual({int(k[:2]) for k in qual},set(range(1,13)))
        self.assertEqual(sum(x["completed"]+x["incomplete"] for v in w["workers"].values() for x in v["runs"]),w["confirmed_responses"])
        edits=read("INTEGRATIONS") if (Q/"INTEGRATIONS.json").exists() else {}
        for role,row in w["workers"].items():
            self.assertEqual(row["runs"][-1]["status"],"submitted");self.assertEqual(row["runs"][-1]["files"],row["files"])
            self.assertGreater(qual[role]["tests"],0);self.assertEqual(qual[role]["skipped"],0)
            self.assertRegex(r["checks"][role]["sha256"],"^[0-9a-f]{64}$")
            for f,pin in row["files"].items():
                local=sha(Q/"workers"/role/f);self.assertEqual(row["integrated"][f],local)
                if local!=pin:self.assertEqual(edits[role][f],{"integrated":local,"submitted":pin})


if __name__=="__main__":unittest.main()
