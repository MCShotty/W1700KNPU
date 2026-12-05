"""Verify original API receipts, then qualify each submission in its own networkless filesystem."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from tempfile import TemporaryDirectory
from unittest.mock import patch

import outer_pair as p
from outer_pair import HERE,ROOT,W23,get,need
import band_workers as old
qa=old.qa


def box(where,role,out,cmd,env=(),timeout=180):
    need(where==HERE and role.parent==HERE/"workers","Wrong qualification scope")
    num=int(role.name[:2]);assets=get(HERE/"SCOPES.json")[role.name]
    follow=HERE/"FOLLOWUP_SCOPES.json"
    if follow.exists():assets=assets+get(follow).get(role.name,[])
    binds={(ROOT/a,ROOT/a) for a in assets if not a.startswith("@native/")}
    for base,names in ((W23,("PAIR","FULL_PAIR","OUTER","BOOT","PRODUCTION","ADMISSION","CONTROL_OWNER","LINKED","SERVICE")),
                       (HERE,("PAIR","BOOT","SERVICE","PREFIX","LINKED","PRODUCTION","LOADER","PROJECTIONS"))):
        for name in names:
            path=base/(name+".json")
            if path.is_file():binds.add((path,path))
    binds.update({(role,role),(role,Path("/role")),(ROOT/".local/npu-reset/python-lib",Path("/pylib")),
                  (ROOT/"firmware/source-lock.json",ROOT/"firmware/source-lock.json")})
    inputs={}
    py=["/role","/pylib"]
    if num in (1,4):binds.add((p.FW,p.FW))
    if num==8:
        inputs.update(W24_FORWARD_ELF=(p.parent.CACHE/"forward.elf","/inputs/forward.elf"),
                      W24_PUBLISHER_ELF=(p.pairs.CACHE/"band.elf","/inputs/publisher.elf"))
    if num in (3,6,8):
        # Give runtime reviewers only the public Python modules loaded by this fixture and its pinned CPU inputs.
        import outer_run
        modules={Path(m.__file__).resolve() for m in tuple(sys.modules.values()) if getattr(m,"__file__",None)}
        modules={f for f in modules if f.is_relative_to(ROOT) and f.suffix==".py" and ".local" not in f.parts}
        modules.update((ROOT/"research/checkpoints/2026-12-03-cold-probe/build.py",
                        ROOT/"research/checkpoints/2026-12-04-tx7-joint-irq/inputs.py"))
        binds.update((m,m) for m in modules)
        py.extend(str(path) for path in dict.fromkeys([HERE,W23,*sorted({m.parent for m in modules})]))
        for view in ("parent","child","selected"):
            for kind in ("CODE","DATA"):
                asset=p.CACHE/view/kind;binds.add((asset,asset))
    if num==9:
        for name in ("BOOT","PAIR"):
            path=p.pairs.W22/(name+".json");binds.add((path,path))
    if num==5 and (p.CACHE/"loader-review").is_dir():
        inputs.update(W24_LOADER_CAPTURE=(p.CACHE/"loader-review","/inputs/capture"),
                      W24_LOADER_BINARY=(p.cold.parent.BASE/"publication/gate-loader/test","/inputs/loader"),
                      W24_LOADER_SOURCE=(p.cold.parent.cold.SRC,"/inputs/driver.c"))
    if num in (1,4,8,10,12):
        inputs["W24_ELF"]=(p.CACHE/"outer.elf","/inputs/outer.elf")
    if num in (1,3,4,5,6,8,10,12):
        inputs.update(W24_PARENT_CODE=(p.CACHE/"parent/CODE","/inputs/parent.code"),
                      W24_CHILD_CODE=(p.CACHE/"child/CODE","/inputs/child.code"))
    if num in (4,5):
        inputs.update(W24_PARENT_DATA=(p.CACHE/"parent.data","/inputs/parent.data"),
                      W24_CHILD_DATA=(p.CACHE/"child.data","/inputs/child.data"),
                      W24_MANIFEST=(p.cold.parent.i["RAW"]/"manifest.json","/inputs/manifest.json"))
    binds.update((src,Path(dst)) for src,dst in inputs.values())
    libs=("/usr","/lib","/lib64","/bin","/etc/ld.so.cache","/etc/alternatives")
    args=["bwrap","--unshare-all","--die-with-parent","--new-session","--proc","/proc","--dev","/dev","--tmpfs","/tmp",
          *[v for x in libs for v in ("--ro-bind",x,x)],*[v for src,dst in sorted(binds) for v in ("--ro-bind",src,dst)],
          "--bind",out,"/out","--chdir","/role","/usr/bin/env","-i","HOME=/tmp","LC_ALL=C","PATH=/usr/bin:/bin",
          "PYTHONPATH="+":".join(py),"W24_LIVE=1","W24_RX_REPLAY=1","W24_ROOT="+str(ROOT),"W24_HERE="+str(HERE),"W23_HERE="+str(W23),
          "W24_SOURCE_LOCK="+str(ROOT/"firmware/source-lock.json"),*[key+"="+dst for key,(_,dst) in inputs.items()],*env,*cmd]
    b=subprocess.run(args,timeout=timeout,text=True,capture_output=True)
    if b.returncode:raise ValueError((b.stdout+b.stderr)[-5500:])
    return b.stdout+b.stderr


def invoke(num,code,observations=None):
    role,=(HERE/"workers").glob(f"{num:02d}-*")
    with TemporaryDirectory(dir="/dev/shm") as td:
        if observations is not None:(Path(td)/"observations.json").write_text(json.dumps(observations,separators=(",",":")))
        return json.loads(box(HERE,role,Path(td),["python3","-B","-c",code]))


def collect(waves,final):
    interruptions=[]
    def parse(blob):
        row=json.loads(blob)
        if not isinstance(row,dict) or "calls" not in row:return row
        for call in row["calls"]:
            if call.get("http")!=200 or call.get("id"):continue
            need(row["status"]=="failed" and call is row["calls"][-1] and "10054" in row.get("error","") and
                 call.get("request_id","").startswith("req_") and "response_status" not in call and "returned_model" not in call,
                 "An apparently successful request lacks complete model evidence")
            interruptions.append(dict(role=row["role"],round=call["round"],receipt=p.digest(blob),
                                      http_headers=200,reason="connection reset before response body",counted=False))
            # Ignore only for the success counter; the raw receipt and its previous-receipt hash are preserved.
            call["http"]=None
        return row
    with patch.object(qa.collect,"HERE",HERE),patch.object(qa.collect,"json",SimpleNamespace(loads=parse)):
        result=qa.collect.collect(waves,final)
    result["incomplete_transport"]=interruptions
    if final:
        extras=get(HERE/"RETAINED_FILES.json")
        for role,row in result["workers"].items():
            folder=HERE/"workers"/role;previous=extras.get(role,{})
            need({f.name for f in folder.iterdir() if f.is_file()}==set(row["files"])|set(previous),"Unaccounted worker file: "+role)
            for name,source in previous.items():
                need(row["runs"][source["run"]]["files"][source["source"]]==source["sha256"]==p.sha(folder/name),
                     "Retained baseline worker module does not match its submitted bytes")
        result["retained_files"]=extras
    return result


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("action",choices=("collect","qa"));ap.add_argument("waves",type=Path,nargs="*")
    ap.add_argument("--partial",action="store_true");ap.add_argument("--only",type=int,nargs="+");ap.add_argument("--write",action="store_true")
    a=ap.parse_args()
    if a.action=="collect":
        need(a.waves,"No private direct API receipts provided")
        r=collect(a.waves,not a.partial)
        if not a.partial:(HERE/"WORKERS.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
        print(len(r["workers"]),"worker submissions;",r["confirmed_responses"],"confirmed direct responses")
    else:
        with patch.object(qa,"box",box):r=qa.checks(HERE,a.only)
        need(not any(v.get("skipped",0) for v in r.values()),"Skipped cases in worker qualification")
        if a.only:need({int(k[:2]) for k in r}==set(a.only),"Missing requested worker")
        else:
            s=json.dumps(r,sort_keys=True,indent=2)+"\n";dest=HERE/"QUALIFIED.json"
            if a.write:dest.write_text(s)
            else:need(s==dest.read_text(),"Worker qualification changed")
