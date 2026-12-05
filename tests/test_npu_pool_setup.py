"""Self-contained verification of the W28 public setup and passive cold-run evidence."""
import hashlib
import json
from pathlib import Path
import struct
import unittest

ROOT=Path(__file__).resolve().parents[1]
Q=ROOT/"research/checkpoints/2026-12-05-npu-pool-setup"
W27=Q.with_name("2026-12-05-npu-secondary-return")
W26=Q.with_name("2026-12-05-npu-pool-init")
CODE="7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c"
DESC=[(0x3e901b9c,28),(0x3e901ba0,0),(0x3e901ba8,29),(0x3e901bac,0),(0x3e901bb8,19),(0x3e901bbc,0),(0x3e901bc4,20),(0x3e901bc8,0)]


def get(k,d=Q):return json.loads((d/(k+".json")).read_bytes())
def digest(v):return hashlib.sha256(v).hexdigest()
def sha(f):return digest(f.read_bytes())
def norm(d):return digest(json.dumps(d,sort_keys=True,separators=(",",":")).encode())


class PoolSetup(unittest.TestCase):
    def test_full_stationary_source_and_pair(self):
        r=get("PAIR");b=r["build"]
        self.assertFalse(r["physical"] or r["production_selected"])
        self.assertEqual((b["code"],b["parent"],b["parent_code"]),(CODE,sha(W27/"PAIR.json"),get("PAIR",W27)["build"]["code"]))
        for k,v in b["sources"].items():self.assertEqual(sha(ROOT/"firmware/npu/pool-setup"/k),v)
        self.assertEqual(b["header"],sha(ROOT/"firmware/npu/rx-startup/w19.h"))
        self.assertEqual({k:v["bytes"] for k,v in b["sections"].items()},{".setup_leaf":66,".setup_builder":212,".setup_routes":952,".setup_text":82})
        self.assertEqual((len(b["paths"]),len(b["symbols"]),b["different_code_bytes"],len(set(b["redigested_refusals"]))),(6,12,998,26))
        src=get("SOURCE");self.assertEqual(src["pair"],sha(Q/"PAIR.json"))
        self.assertEqual(src["unchanged_outside_replaced_words"],254)
        for mode,rows in src["stationary"].items():
            self.assertEqual({k:v["instructions"] for k,v in rows.items()},{".setup_leaf":21,".setup_builder":69})
            self.assertEqual({k:v["sha256"] for k,v in rows.items()},b["stationary"][mode]["bodies"])
        self.assertEqual(src["stationary"]["stock"][".setup_builder"]["sha256"],get("SOURCE",W26)["references"]["boot"]["original"])
        ext=src["independent_leaf"];d=Q/"workers/02-standalone-source"
        self.assertEqual((ext["source"],ext["linker"],ext["body"]),(sha(d/"leaf_reference.S"),sha(d/"leaf_reference.ld"),src["stationary"]["stock"][".setup_leaf"]["sha256"]))

    def test_linked_reachable_extents(self):
        b=get("PAIR")["build"];l=get("LINKED")
        self.assertEqual(l["elf"],b["elf"]);self.assertEqual(set(l["symbols"]),set(b["symbols"]))
        for k,v in l["symbols"].items():
            self.assertEqual((v["pc"],v["elf_bytes"]),(b["symbols"][k]["pc"],b["symbols"][k]["bytes"]))
            self.assertEqual(v["analyzed_bytes"],{"w28_standalone":4,"w28_builder":6}.get(k,v["elf_bytes"]))
        self.assertEqual(b["symbols"]["w28_standalone"]["bytes"],66)
        self.assertEqual(b["symbols"]["w28_builder"]["bytes"],212)
        self.assertTrue(all(0x8405b000<=v["pc"]<v["pc"]+v["bytes"]<=0x8405b800 for k,v in b["symbols"].items() if k not in ("w28_standalone","w28_builder")))

    def test_all_fixed_stores_and_inherited_cold(self):
        b=get("BOOT");pair=get("PAIR")["build"];prior=get("BOOT",W27);orig=get("BOOT",W26)
        order=[[a,4,v] for a,v in DESC]+[[0x3e901b88,4,"8a"],[0x3e901ba4,2,0],[0x3e901b80,2,0],
                                            [0x3e901b84,4,"12"],[0x3e901bc0,4,"1d"],[0x3e901bb4,2,0],[0x3e901b94,2,0]]
        self.assertEqual(b["previous"],sha(W27/"BOOT.json"));self.assertFalse(b["observer_writes"] or b["physical"])
        for side,c in b["cohorts"].items():
            self.assertEqual(c["pre"]["code"]["sha256"],CODE if side=="child" else pair["parent_code"])
            self.assertEqual((c["allocated_ids"],c["descriptor_effects"],c["park"]),(2048,8192,{"admission":0,"parked":[1]*8}))
            self.assertEqual(c["initializer"],orig["initializer"]["child"]);self.assertEqual(c["limit"],get("CAPACITY",W26)["cohorts"]["child"])
            for k,kold in (("inherited","inherited_cohort"),("builder","builder"),("capacity","capacity"),("secondary_visits","visits")):
                self.assertEqual(c[k],prior["cohorts"]["child"][kold])
            x=b["phases"][side]
            self.assertEqual([[e["cell"],e["width"],e["value"]] for e in x["stores"]],order)
            self.assertEqual(x["standalone"],0);self.assertEqual(len(x["calls"]),5 if side=="child" else 0)
            if side=="child":
                self.assertEqual([e[1] for e in x["calls"]],["descriptors","pointer","clear_small","pointer","finish"])
                for e in x["stores"]:
                    sf=pair["symbols"][pair["paths"][e["phase"]]["callee"]]
                    self.assertTrue(sf["pc"]<=e["pc"]<sf["pc"]+sf["bytes"])
            else:self.assertTrue(all(0x84004e76<=e["pc"]<0x84004f4a for e in x["stores"]))

    def test_full_register_rejoins(self):
        r=get("PHASES");b=get("BOOT")
        self.assertEqual([r["boot"],r["leaf"],r["capture"]],[sha(Q/"BOOT.json"),sha(Q/"LEAF.json"),b["register_capture"]])
        self.assertEqual((r["cold_joins_per_image"],r["vectors_per_image"],r["registers_per_vector"],r["standalone_joins_per_image"]),(5,10,32,6))
        self.assertEqual(r["cohorts"]["child"],r["cohorts"]["parent"])
        for k,x in r["cohorts"]["child"].items():
            self.assertEqual(x["changed"],{"boot":[2,10,14,15],"finish":[15]}.get(k,[]))
            for side in ("parent","child"):
                for phase in ("before","after"):self.assertEqual(x[phase],b["phases"][side]["stages"][k][phase]["gpr"])

    def test_resident_publication_precedes_wait_entry(self):
        r=get("WAIT");b=get("BOOT");self.assertEqual(r["boot"],sha(Q/"BOOT.json"))
        e=r["events"];self.assertEqual(e,b["resident"]["parent"]);self.assertEqual(e,b["resident"]["child"])
        self.assertEqual([v[0] for v in e],["published","guest-store","builder-read","guest-store","native-wait","builder-read"])
        self.assertEqual(e[:3],[["published","zero"],["guest-store",0,0x84000096,"zero"],["builder-read",0,0x84004f0a,"zero"]])
        self.assertEqual(e[3],[ "guest-store",0,0x8400e320,r["pointer_hash"]])
        self.assertEqual(e[4:], [["native-wait",0,0x8400420a,100],["builder-read",0,0x84004f16,r["pointer_hash"]]])
        for word in r["linked_words"].values():
            self.assertEqual((word&127,word>>12&7,word>>15&31,word>>20&31,(word>>25<<5)|(word>>7&31)),(0x23,2,14,15,0x380))

    def test_worker_calls_and_inner_resume(self):
        b=get("BOOT");self.assertEqual(b["workers"]["parent"],b["workers"]["child"])
        for h,row in b["workers"]["child"].items():
            n=23 if h=="3" else 20;self.assertEqual((row["owner_instruction_visits"],len(row["pc_counts"])),(n,n))
            self.assertEqual({x[1] for x in row["pc_counts"]},{1});self.assertEqual(len(row["entry"]),1)
            self.assertEqual(row["caller"][0][0]+4,row["entry"][0][1]);self.assertEqual(row["original_link_visits"],[])
            e,=row["outgoing"];self.assertEqual((e["rd"],e["issued"],e["arrivals"],e["pc"]),(0,1,1,row["last_owner_pc"]))
            self.assertEqual(e["word"]&0xfff,0x6f)
            self.assertEqual((len(row["park_call"]),len(row["park_entry"]),len(row["park_link_visits"])),(2,2,1))
            for target,ra,sp,i in row["park_entry"]:
                self.assertEqual(row["park_call"][i][2:],[target,ra,sp]);self.assertEqual(ra,row["park_call"][i][0]+4)
                self.assertEqual(row["park_call"][i][1]&0x707f,0x67)
            self.assertEqual(row["terminal_pc"],row["park_entry"][-1][0]);self.assertFalse(row["registration_observed"])

    def test_separate_cold_chronology(self):
        c=get("CHRONOLOGY");self.assertEqual(c["boot"],sha(Q/"BOOT.json"));self.assertFalse(c["observer_writes"] or c["physical"])
        self.assertEqual(c["cohorts"]["parent"],c["cohorts"]["child"])
        for h,rows in c["cohorts"]["child"].items():
            names=[r[0] for r in rows if r[0]!="other-block"]
            self.assertEqual(names[:4],["outer-call","outer-entry","worker-jump","worker-target"])
            self.assertEqual(names.count("inner-block"),2);self.assertEqual(names.count("inner-link"),1)
            self.assertNotIn("outer-link",names)
            self.assertLess(names.index("inner-block"),names.index("inner-link"))
            self.assertEqual(names.count("guest-ret"),1)
            ret=next(row for row in rows if row[0]=="guest-ret");link=next(row for row in rows if row[0]=="inner-link")
            self.assertEqual(ret[2],link[1]);self.assertLess(names.index("guest-ret"),names.index("inner-link"))
            self.assertEqual(names[-2:],["inner-call","inner-block"])

    def test_leaf_states_and_store_prefixes(self):
        r=get("LEAF");self.assertEqual(len(r["cases"]),4);self.assertEqual(len(r["prefixes"]),16)
        for k,ss in r["cases"].items():
            seed,mode,cnt=k.split(":");cnt=int(cnt);ram=bytearray((17*i+31*int(seed))&255 for i in range(0x3000))
            for n,(addr,v) in enumerate(DESC):
                if mode=="equal" or mode=="mixed" and n%2==0:struct.pack_into("<I",ram,addr-0x3e900000,v)
            before=digest(ram)
            for addr,v in DESC:struct.pack_into("<I",ram,addr-0x3e900000,v)
            for side,x in ss.items():
                self.assertEqual((x["before"],x["after"]),(before,digest(ram)))
                self.assertEqual([s[1:] for s in x["events"]],[[a,4,v] for a,v in DESC]*cnt)
                self.assertEqual(len(x["source"]),cnt if side=="child" else 0)
                for entry,join,ret in zip(x["entries"],x["joins"],x["returns"]):
                    want=entry.copy();want[11:16]=[28,29,19,20,0x3e901bc4]
                    self.assertEqual(want,join);self.assertEqual(join,ret["registers"])
        for k,ss in r["prefixes"].items():
            case,n=k.split("/");n=int(n)
            for side,x in ss.items():
                full=r["cases"][case][side];self.assertEqual(x["events"],full["events"][:n]);self.assertEqual(x["halt"],full["events"][n][:3])
                self.assertEqual((x["program"],x["before"]),(full["program"],full["before"]))

    def test_setup_then_normal_returns(self):
        r=get("COMPOSE");self.assertFalse(r["physical"] or r["interstage_host_writes"]);self.assertEqual(r["device_owned_ids"],0)
        self.assertEqual(len(r["cases"]),12)
        for k,x in r["cases"].items():
            order=k[-2:];opposite=r["cases"][k[:-2]+order[::-1]]
            self.assertEqual(x["events"][:8],[["w",a,4,v] for a,v in DESC])
            self.assertEqual([z[0] for z in x["sources"]["child"]],list("D"+order));self.assertEqual([z[0] for z in x["sources"]["parent"]],list(order))
            self.assertEqual([z[0] for z in x["public"] if z[1]=="return"],list("D"+order))
            self.assertEqual((x["regular_id"],x["actual_stages"][0]["events"]),(0x6fff,8));self.assertLess(x["secondary_id"],0x4000)
            self.assertEqual(x["actual_stages"][0],opposite["actual_stages"][0]);self.assertNotEqual(x["actual_stages"][1],opposite["actual_stages"][1])
            self.assertEqual(x["actual_stages"][2],opposite["actual_stages"][2])

    def test_loader_and_shipping_comparator(self):
        r,l=get("LOADER_OBS"),get("LOADER")
        self.assertEqual(len(r["cases"]),8);self.assertEqual(len({v["run_id"] for v in r["cases"].values()}),8)
        self.assertEqual((r["schema"],r["previous"],r["pair"]),("w28-loader-v1",sha(W27/"PAIR.json"),sha(Q/"PAIR.json")))
        for k,row in r["cases"].items():
            m=row["measurements"];self.assertEqual(m,l["cases"][k]["measurements"])
            for a,b,c in (("input_code","before_code","copied"),("input_data","before_data","published_data")):
                size=row["lengths"][a];self.assertEqual((row["lengths"][b],row["lengths"][c]),(size,size));self.assertEqual(row[b],digest(b"\xa5"*size))
            if k in ("candidate","repeated","previous"):self.assertEqual((m["result"],m["copies"],row["input_code"]),(0,2,row["copied"]))
            else:
                self.assertEqual([m[v] for v in ("result","copies","io_reads","io_writes")],[-22,0,0,0])
                self.assertEqual((row["copied"],row["published_data"]),(row["before_code"],row["before_data"]))
        p,o=get("PRODUCTION"),get("ORDERING");self.assertEqual((p["components"],p["linked_tests"],p["raw"]),(23,25,get("PRODUCTION",W27)["raw"]))
        self.assertEqual(o["protected_reserved_component"],"packets");self.assertEqual(len({v["fence_body"] for v in o["cohorts"].values()}),1)
        self.assertEqual(o["cohorts"]["child"]["code"],CODE);self.assertLess(o["first_fence"],o["owner_store"]);self.assertLess(o["owner_store"],o["second_fence"])

    def test_final_direct_api_reviewers(self):
        w,v,c=get("WORKERS"),get("QUALIFIED"),get("CHECKS")
        self.assertEqual((w["model"],w["effort"],w["route"]),("gpt-6.2-sol","max","https://api.openai.com/v1/responses"))
        self.assertEqual(set(v),set(w["workers"]));self.assertEqual(set(c["checks"]),set(v))
        self.assertEqual({int(n[:2]) for n in v},set(range(1,13)))
        self.assertEqual((c["pair"],c["workers"]),(sha(Q/"PAIR.json"),sha(Q/"WORKERS.json")))
        self.assertEqual(sum(a["completed"]+a["incomplete"] for x in w["workers"].values() for a in x["runs"]),w["confirmed_responses"])
        hart5=w["workers"]["09-hart5-cold"]["runs"];self.assertEqual(hart5[0]["status"],"failed");self.assertGreater(hart5[0]["incomplete"],0)
        changes=get("INTEGRATIONS") if (Q/"INTEGRATIONS.json").exists() else {}
        for role,x in w["workers"].items():
            self.assertEqual(x["runs"][-1]["status"],"submitted");self.assertEqual(x["runs"][-1]["files"],x["files"])
            self.assertGreater(v[role]["tests"],0);self.assertEqual(v[role]["skipped"],0)
            self.assertRegex(c["checks"][role]["report_sha256"],"^[0-9a-f]{64}$")
            for name,pin in x["files"].items():
                integrated=sha(Q/"workers"/role/name);self.assertEqual(integrated,x["integrated"][name])
                if pin!=integrated:self.assertEqual(changes[role][name],{"submitted":pin,"integrated":integrated})


if __name__=="__main__":unittest.main()
