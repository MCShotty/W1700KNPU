"""Cross-check linked bodies and admission boundaries without conflating emulated CPU and engine ownership."""
import argparse
import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from band_workers import box
import handoff_pair as base
import forward_pair as full
from handoff_pair import HERE,ROOT,W22,get,need,sha,digest


def worker(num,s):
    role,=(HERE/"workers").glob(f"{num:02d}-*")
    with TemporaryDirectory(dir="/dev/shm") as t:return json.loads(box(HERE,role,Path(t),["python3","-B","-c",s]))


def linked(bundles):
    a=get(HERE/"PAIR.json")["build"];b=get(HERE/"FULL_PAIR.json")["build"]
    manifest_pin=get(W22/"PRODUCTION.json")["raw"]["manifest.json"]
    static=worker(4,"""import json,w23_verify as v
kw=dict(parent_code=v.local_input('W23_PARENT'),parent_data=v.local_input('W23_PARENT_DATA'),tx7_code=v.local_input('W23_TX7'),manifest=v.local_input('W23_MANIFEST'))
p=v.local_candidate('W23_CHILD',v.PUBLICATION_RECEIPT);f=v.local_candidate('W23_FULL',v.FULL_RECEIPT)
print(json.dumps(v.verify_candidate('full',candidate=f,publication=p,manifest_sha256=%r,**kw)))
""" % manifest_pin)
    need(static["manifest_pin_checked"] and static["manifest_sha256"]==manifest_pin,"Selected production manifest not pinned")
    need(set(static["changed_call_sites"])=={*base.CALLS.values(),full.SITE} and not static["physical"] and not static["production_selected"],"Wrong three-call composition")
    gates=static["baseline"]["selected_core2_gate_hooks"]
    need([(r["start"],r["target"]) for r in gates]==[(0x8400ec7e,0x84045744),(0x8400ecc2,0x84045878),(0x8400ece6,0x840459a4)],
         "Wrong selected no-link gate evidence")
    contracts=(("w23_band_publish",a["elf"],base.PUBLISH,48),("w23_band_record",a["elf"],0x8400f386,94),
               ("w23_band_special",a["elf"],0x8400f508,8),("w23_band_forward",b["elf"],full.TARGET,b["function_bytes"]))
    by={}
    for bundle in bundles:
        for r in get(bundle)["records"]:
            if r["operation"]=="analyze_function" and r["provider"]["id"]=="ghidra":
                by[r["subject"]["identity"]["sha256"],r["normalized_result"]["procedure"]["name"]]=r
    analyses={}
    for name,elf,pc,nbytes in contracts:
        r=by[elf,name];n=r["normalized_result"];p=n["procedure"]
        need(int(p["address"],16)==pc and p["body"]["total_bytes"]==nbytes and p["body"]["contains_entry"],"Wrong source/object extent")
        if name=="w23_band_special":need(n["assembly"][-1]=="0x8400f50e: c.j 0x8400f3c8","Different packing tail")
        if name=="w23_band_record":need(any("0x8400f508" in l for l in n["assembly"]) and n["assembly"][-1].startswith("0x8400f3e2:"),"Physical layout of field branch changed")
        analyses[name]=dict(pc=pc,bytes=nbytes,elf=elf,dossier=r["evidence_id"],assembly=digest("\n".join(n["assembly"]).encode()),
                            pseudocode=digest(n["pseudocode"].encode()))
    return dict(publisher=sha(HERE/"PAIR.json"),full=sha(HERE/"FULL_PAIR.json"),ghidra=analyses,composition=static,physical=False)


def admission():
    r=worker(7,"import json,core2_admission as k;print(json.dumps(k.from_local_inputs()))")
    b=get(HERE/"BOOT.json");runs={}
    for name,v in b["cohorts"].items():
        hits=v["observed_sites"];seq=v["first_site_per_hart"]
        need([z[:2] for z in seq]==[[2,"hart2_entry"],[2,"worker"],[2,"gate_core2_startup_site"],[2,"gate_core2_startup"]] and
             all(hits[k]==0 for k in ("gate_core2_outer","gate_core2_idle","rx_service","original_writer","source_writer","original_publish","source_publish")),
             "Cold path reached a service or an unexpected admission phase")
        runs[name]=dict(observed=seq,hart2_poll=v["terminal_pcs"]["2"],before_service=True,code=v["pre"]["code"]["sha256"])
    return dict(boot=sha(HERE/"BOOT.json"),selected_gate_receipt=sha(base.W22.with_name("2026-12-04-npu-cold-admission")/"GATE_OWNER.json"),
                actual_resets=runs,static_vs_original=r["admission_comparison"],conditions=r["retail_native_conditions"],
                earlier_window=r["natural_owner"],physical=False)


def outer():
    r=worker(2,"import json,native_rx;print(json.dumps(native_rx.run_suite()))")
    need(r["passed"] and r["parent_sha256"]==base.PARENT and not r["modeled_callees"] and
         not any(r[k] for k in ("physical","irq_synthesized","engine_retirement_observed","production_integration")),
         "Wrong outer-service proof boundary")
    cases={}
    for name,row in r["cases"].items():
        a,b=row["reference"],row["proposal"]
        need(row["passed"] and not row["issues"] and a["error"] is None and b["error"] is None and
             all(a[k]==b[k] for k in ("events","ordered_sha256","result","final_sha256")) and
             (a["band_ptr"] is None)==(b["band_ptr"] is None),
             "Original/proposal mismatch: "+name)
        cases[name]=dict(events=a["events"],ordered=a["ordered_sha256"],returned=a["result"],state=a["final_sha256"],
                         stack_output={"native":a["band_ptr"],"proposal":b["band_ptr"]})
    return dict(parent=r["parent_sha256"],build=r["build"],cases=cases,modeled_callees=r["modeled_callees"],
                modeled_instruction_inputs=r["modeled_instruction_inputs"],active_outer="native",linked_into_candidate=False,
                irq_synthesized=False,engine_retirement_observed=False,physical=False)


def copy_service():
    rows=worker(8,"""import copy_predecessor as s,json
rows={}
for role in s.PINS:
    img=s.load(role);cases={}
    for band in (0,1):
        for case in ("empty","normal"):
            x=s.trial(img,band,case)
            assert x.pcs[0]==s.SERVICE and s.WORKER not in x.pcs
            cases[str(band)+":"+case]=dict(first_pc=x.pcs[0],stop=x.stop,abi_restored=x.abi_restored,
                                            returned=x.a0 if case=="empty" else None,instructions=len(x.pcs))
    rows[role]=dict(code=img.digest,cases=cases)
print(json.dumps(rows))
""")
    for role,row in rows.items():
        for key,case in row["cases"].items():
            if key.endswith(":empty"):need(case["stop"]=="empty-return" and case["returned"]==0 and case["abi_restored"],"Changed ordinary service return")
            else:need(case["stop"]==("retail-first-done-load" if role=="W23_RETAIL" else "checked-target-before-access"),"Changed copy boundary")
    return dict(images=rows,worker_edges="static only",execution_origin="standalone normal callable entry",
                hardware_completion_observed=False,physical=False)


def production():
    spec=importlib.util.spec_from_file_location("_w22_production",W22/"production.py")
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);r=m.run()
    need(r==get(W22/"PRODUCTION.json") and r["raw"]["CODE.bin"]==get(HERE/"FULL_PAIR.json")["loader"]["rows"]["parent"]["copied"],
         "Independent production build differs")
    return dict(selected_comparison=sha(W22/"PRODUCTION.json"),lock=r["lock"],raw=r["raw"],component_count=len(r["components"]),
                linked_image_tests=r["linked_image_tests"],physical=False,experimental_selected=False)


if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("check",choices=("linked","admission","production","outer","copy"));p.add_argument("--bundle",type=Path,nargs="+")
    p.add_argument("--write",action="store_true");a=p.parse_args()
    if a.check=="linked":need(a.bundle and len(a.bundle)==2,"Both original linked Ghidra bundles are required");result=linked(a.bundle)
    else:result={"admission":admission,"production":production,"outer":outer,"copy":copy_service}[a.check]()
    s=json.dumps(result,sort_keys=True,indent=2)+"\n";dest=HERE/(a.check.upper()+".json")
    if a.write:dest.write_text(s)
    else:need(dest.read_bytes()==s.encode(),"Different independent "+a.check+" evidence")
    print(a.check,"verified")
