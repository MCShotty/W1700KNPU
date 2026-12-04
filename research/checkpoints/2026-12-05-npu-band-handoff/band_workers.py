"""Independent qualification of this cohort's exact direct-API files and pinned local inputs."""
import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from unittest.mock import patch

from handoff_pair import HERE,W22,ROOT,CACHE,prior,need,get
import worker_qa as qa

def box(where,role,out,cmd,env=(),timeout=200):
    need(where==HERE and role.parent==HERE/"workers","Wrong worker sandbox")
    refs=get(HERE/"SCOPES.json")[role.name]+get(HERE/"FOLLOWUP_SCOPES.json").get(role.name,[])
    selected=CACHE/"selected/CODE";parent=CACHE/"parent/CODE"
    extra={"W20_CODE":(prior.CACHE/"parent/CODE","/images/w20"),
           "W23_TX7":(selected,"/images/tx7"),"W23_PARENT":(parent,"/images/parent"),
           "W23_RETAIL":(prior.previous.cold.parent.cold.ORIG/"en7581_MT7996_npu_rv32.bin","/images/retail"),
           "W23_PARENT_DATA":(CACHE/"parent.data","/images/parent.data"),"W23_MANIFEST":(prior.cold.parent.i["RAW"]/"manifest.json","/images/manifest.json"),
           "W23_CHILD":(CACHE/"child/CODE","/images/child"),"W23_CHILD_DATA":(CACHE/"child.data","/images/child.data"),
           "W23_CHILD_ELF":(CACHE/"band.elf","/images/child.elf")}
    full=CACHE.with_name("w1700k-band-forward-23")
    if (full/"forward.elf").exists():
        extra.update(W23_FULL=(full/"child/CODE","/images/full"),W23_FULL_DATA=(full/"child.data","/images/full.data"),
                     W23_FULL_ELF=(full/"forward.elf","/images/full.elf"))
    mapped=[(ROOT/f,ROOT/f) for f in refs if not f.startswith("@native/")]
    mapped.extend([(HERE/f,HERE/f) for f in ("PAIR.json","FULL_PAIR.json","BOOT.json") if (HERE/f).is_file()])
    mapped.extend([(qa.W19,"/shared"),(ROOT/".local/npu-reset/python-lib","/pylib"),
                   (ROOT/".local/npu-barrier/lld/usr/lib/llvm-21/bin","/linker"),(role,"/role"),(role,role)])
    mapped.extend(extra.values());libs=("/usr","/bin","/lib","/lib64","/etc/ld.so.cache","/etc/alternatives")
    args=["bwrap","--unshare-all","--die-with-parent","--new-session","--proc","/proc","--dev","/dev","--tmpfs","/tmp",
          *[a for p in libs for a in ("--ro-bind",p,p)],*[a for s,d in dict.fromkeys(mapped) for a in ("--ro-bind",s,d)],
          "--bind",out,"/out","--chdir",ROOT,"/usr/bin/env","-i","HOME=/tmp","LC_ALL=C","PATH=/linker:/usr/bin:/bin",
          "PYTHONPATH=/role:/pylib","W23_REPO_ROOT="+str(ROOT),"W23_ROOT="+str(ROOT),"W23_REPO="+str(ROOT),
          "W23_PROJECT_ROOT="+str(ROOT),"W23_RECEIPTS_ROOT="+str(ROOT),"W23_REQUIRE_REAL=1",
          "SERVICE_LEDGER_REQUIRE_ACTUAL=1","SERVICE_LEDGER_REQUIRE_RECEIPTS=1",
          "W1700K_REPO="+str(ROOT),"W19_REPO_ROOT="+str(ROOT),"W23_PROOF_DIR="+str(HERE),
          *[f"{n}={path}" for n,(_,path) in extra.items()],*env,*cmd]
    p=subprocess.run(args,text=True,capture_output=True,timeout=timeout)
    if p.returncode:raise ValueError((p.stdout+p.stderr)[-4800:])
    return p.stdout+p.stderr

def collect_submissions(waves,final):
    # A declined optional expansion never supersedes its earlier finished assignment.
    # Keep the terminal decision visible, but never read or integrate its partial artifacts.
    restricted={};previous_receipts={};confirmed=set()
    with TemporaryDirectory(dir="/dev/shm") as tmp:
        verified=[]
        for i,wave in enumerate(waves):
            directory=Path(tmp)/str(i);directory.mkdir();verified.append(directory)
            for path in sorted(wave.glob("*/receipt.json")):
                row=get(path);role=path.parent.name
                need(role not in restricted,"Unexpected continuation after provider restriction")
                last=(row["calls"] or [{}])[-1]
                denied=row["status"]=="failed" and last.get("http")==400 and "flagged for possible cybersecurity risk" in last.get("error","").lower()
                for call in row["calls"]:
                    if call.get("http")!=200:continue
                    request=call["request_id"]
                    need(request not in confirmed and request.startswith("req_") and call["id"].startswith("resp_") and
                         (call["returned_model"],call["returned_effort"])==("gpt-6.2-sol","max"),"Duplicate or unverified direct response")
                    confirmed.add(request)
                if denied:
                    need(role=="09-band-ring-binding" and previous_receipts.get(role)==(row.get("previous_receipt_sha256"),"submitted") and
                         row["endpoint"]=="https://api.openai.com/v1/responses", "Not a supplementary request tied to a completed worker")
                    restricted[role]=dict(status="declined_by_api",http_status=400,reason="cybersecurity safeguard",retry_or_reroute=False,
                                          digest=qa.collect.sha(path.read_bytes()),previous_receipt=row["previous_receipt_sha256"],
                                          confirmed_responses_before_denial=sum(c.get("http")==200 for c in row["calls"]),artifacts_integrated=False)
                else:(directory/role).symlink_to(path.parent.resolve(),target_is_directory=True)
                previous_receipts[role]=(qa.collect.sha(path.read_bytes()),row["status"])
        with patch.object(qa.collect,"HERE",HERE):result=qa.collect.collect(verified,final)
    result["submitted_lineage_responses"]=result["confirmed_responses"]
    result["unsubmitted_followups"]=restricted
    if final:need(result["submitted_lineage_responses"]+sum(x["confirmed_responses_before_denial"] for x in restricted.values())==len(confirmed),"Unaccounted direct responses")
    result["confirmed_responses"]=len(confirmed)
    return result


if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("action",choices=("collect","qa"));p.add_argument("waves",type=Path,nargs="*")
    p.add_argument("--only",nargs="+",type=int);p.add_argument("--partial",action="store_true");p.add_argument("--write",action="store_true")
    a=p.parse_args()
    if a.action=="collect":
        need(a.waves,"Missing private direct API receipts")
        r=collect_submissions(a.waves,not a.partial)
        if not a.partial:(HERE/"WORKERS.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
        print(len(r["workers"]),"complete submissions;",r["confirmed_responses"],"confirmed direct API responses")
    else:
        with patch.object(qa,"box",box):r=qa.checks(HERE,a.only)
        need(not any(row.get("skipped",0) for row in r.values()),"Raw or other worker tests skipped")
        if a.only:need({int(k[:2]) for k in r}==set(a.only),"Missing requested role")
        else:
            s=json.dumps(r,sort_keys=True,indent=2)+"\n";dest=HERE/"QUALIFIED.json"
            if a.write:dest.write_text(s)
            else:need(dest.read_bytes()==s.encode(),"Different qualification results")
