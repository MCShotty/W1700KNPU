"""Bind the independent worker checks to the actual linked bytes and captured owners."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from buffer_pair import HERE,SITE,TARGET,ORIGINAL,CALL,need,get,sha,digest,views
from buffer_workers import box


def worker(number, script, *, module=False):
    role,=(HERE/"workers").glob(f"{number:02d}-*")
    with TemporaryDirectory(dir="/dev/shm") as tmp:
        command=["python3","-B",*([str(Path("/role")/script)] if module else ["-c",script])]
        return json.loads(box(HERE,role,Path(tmp),command))


def static(bundle):
    p=get(HERE/"PAIR.json")["build"]; b=get(HERE/"BOOT.json")
    d=worker(3,"""import json,os
from pathlib import Path
from pop_route import verify_w22
names=('W22_PARENT','W22_PARENT_DATA','W22_PARENT_ELF','W22_SELECTED_MANIFEST','W22_CHILD','W22_CHILD_RAW_DATA','W22_CHILD_ELF')
print(json.dumps(verify_w22(*(Path(os.environ[n]).read_bytes() for n in names))))
""")
    need(d["body_sha256"]==p["body_sha256"] and d["candidate_elf_sha256"]==p["elf"] and d["all_other_bytes_equal"],"Independent layout differs")
    trace=worker(12,"reset_proof.py",module=True)
    need(trace["result"]=="published-w22-receipts-match" and trace["normalized_pop_sha256"]==b["pops"]["child"]["normalized"]
         and not trace["hardware_grant_observed"],"Independent cold proof differs")
    records={r["normalized_result"]["procedure"]["name"]:r for r in get(bundle)["records"]
             if r["operation"]=="analyze_function" and r["subject"]["identity"]["sha256"]==p["elf"]}
    out={}
    for name,pc,size,needle in (("w22_startup_pop_target",SITE,4,"0x84055bf2: lui s9, 0x84057"),
                                ("w19_rx_id_pop_4c16",TARGET,p["bytes"],"0x84057030: lw zero, 0x0, a0")):
        r=records[name];n=r["normalized_result"];s=n["procedure"]
        need(r["provider"]["id"]=="ghidra" and int(s["address"],16)==pc and s["body"]["total_bytes"]==size and needle in n["assembly"],
             "Ghidra did not match the linked source")
        out[name]=dict(pc=pc,bytes=size,dossier=r["evidence_id"],assembly_sha256=digest("\n".join(n["assembly"]).encode()),verified_instruction=needle)
    return dict(pair=sha(HERE/"PAIR.json"),boot=sha(HERE/"BOOT.json"),layout=d,reset=trace,ghidra=out,physical=False)


def runtime():
    r=worker(8,"""import json
from dataclasses import asdict
from hashlib import sha256
import w22_child_runtime as m
images=m.load('W22_PARENT'),m.load('W22_CHILD'); att=m.attest_pair(*images);rows={}
for ring in (0,1):
 for case in m.CASES:
  for phase in (m.PHASES if case in ('owned','empty-pop') else ('boundary',)):
   a,b=m.compare_trial(*images,ring,case,phase);t=asdict(a)
   rows[f'{ring}:{case}:{phase}']=dict(stop=t['stop'],pc=t['pc'],pop_link=t['pop_link'],pop_a0=t['pop_a0'],
    pop_abi=t['pop_abi_ok'],trace_sha256=sha256(json.dumps(t,sort_keys=True,separators=(',',':')).encode()).hexdigest())
print(json.dumps({'layout':att,'cases':rows}))
""")
    need(len(r["cases"])==16,"Missing runtime schedules")
    for ring in (0,1):
        for name in ("owned","empty-pop"):
            t=r["cases"][f"{ring}:{name}:pop-return"]
            need(t["pc"]==0x84009e78 and t["pop_link"]==0x84009e78 and t["pop_abi"],"Wrong runtime owner")
    return dict(pair=sha(HERE/"PAIR.json"),original_pop=ORIGINAL,startup_return=CALL+2,runtime_return=0x84009e78,
                runtime=r,modeled_hart_id=True,device_irq=False,physical=False)


def owners():
    q=worker(9,"import os,json;from pathlib import Path;from qdma_owner_check import verify_checkout;print(json.dumps(verify_checkout(Path(os.environ['QDMA_REPO']))))")
    g=worker(11,"import os,json;from pathlib import Path;from verify_copy_generation import read_catalog,verify_documents;print(json.dumps(verify_documents(read_catalog(Path(os.environ['GDMA_SOURCE_ROOT'])))))")
    bus=get(HERE/"STOP_BUS.json")
    need(q["pending_tx_owner"]==g["drain_protection"]["pending_tx_owner"]=="retain" and
         not any((q["clear_pending_backing"],q["physical_retirement_proven"],g["drain_protection"]["platform_retirement_proven"],
                  g["generation_identity"]["matching_engine_ticket_established"])),"Unobserved engine ownership was granted")
    need(q["npu_receipt_boundary"]["full_owner"]==g["mailbox_stop_receipt"]["full_owner"]==bus["full_owner"],"Different reference owner")
    return dict(stop_bus=sha(HERE/"STOP_BUS.json"), qdma=dict(patch=q["artifacts"]["s3"]["sha256"],registers=q["publication_registers"],
                transitions=q["transitions"],guard_cases=q["november_receipt"]["native_cases"],retirement=q["physical_retirement_proven"]),
                gdma=dict(known_routes=g["known_routes"],generation=g["generation_identity"],drain=g["drain_protection"]),
                no_cross_engine_join=True, pending_tx_owner="retain",physical=False)


def catalog():
    r=worker(7,"catalog_diff.py",module=True)
    reference=r["TX7"]
    need(set(r)=={"TX7","W20"} and reference["code"]!=r["W20"]["code"] and
         {k:v for k,v in reference.items() if k!="code"}=={k:v for k,v in r["W20"].items() if k!="code"},"Different fallback ROM or state transitions")
    need([(v["selector"],len(v["defined"])) for v in reference["selectors"]]==[(0,6),(1,18)] and
         reference["zero_size_defined"]==[] and not reference["exhaustion"]["quota_reachable"],"Catalog scope changed")
    images=views()
    need(images["parent"][0][0x4ff8:0x5200]==images["child"][0][0x4ff8:0x5200],"Unrelated original leaf changed")
    return dict(cohorts={k:v["code"] for k,v in r.items()},reference={k:v for k,v in reference.items() if k!="code"},
                child_leaf_identical=True,executed_on=["TX7","W20"],physical=False)


if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("check",choices=("static","runtime","owners","catalog"));p.add_argument("--bundle",type=Path)
    p.add_argument("--write",action="store_true");a=p.parse_args()
    if a.check=="static":
        need(a.bundle is not None,"Supply the private linked-ELF Ghidra evidence bundle")
        out=static(a.bundle)
    else:out={"runtime":runtime,"owners":owners,"catalog":catalog}[a.check]()
    s=json.dumps(out,sort_keys=True,indent=2)+"\n";dest=HERE/(a.check.upper()+".json")
    if a.write:dest.write_text(s)
    else:need(dest.read_bytes()==s.encode(),"Different independent "+a.check+" evidence")
    print("Verified independent",a.check,"evidence")
