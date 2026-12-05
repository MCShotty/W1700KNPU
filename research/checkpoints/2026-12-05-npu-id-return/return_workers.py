"""Hash-check the direct Responses submissions and execute each Python suite offline."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
import return_pair as p
from return_pair import HERE,W24,ROOT,get,need
import workers_qa as previous
qa=previous.qa


def box(where,role,out,cmd,env=(),timeout=150):
    need(where==HERE and role.parent==HERE/"workers","Unscoped qualification")
    paths=get(HERE/"SCOPES.json")[role.name]
    follow=HERE/"FOLLOWUP_SCOPES.json"
    if follow.exists():paths=paths+get(follow).get(role.name,[])
    binds={(ROOT/f,ROOT/f) for f in paths if not f.startswith("@native/")}
    for loc,names in ((HERE,("PAIR","RETURN","CHAIN","PREFIX","BOOT","ORDERING","LOADER","CONTINUITY","LINKED","REFERENCE","PRODUCTION")),
                      (W24,("PAIR","BOOT","SERVICE","PREFIX","LINKED","LOADER","WORK_CHECKS","ORDERING","PRODUCTION")),
                      (p.outer.W23,("FULL_PAIR",))):
        for n in names:
            f=loc/(n+".json")
            if f.is_file():binds.add((f,f))
    binds.update({(role,Path("/role")),(role,role),(ROOT/".local/npu-reset/python-lib",Path("/pylib")),(p.FW,p.FW)})
    num=int(role.name[:2]);py=["/role","/pylib"]
    if num in (2,3,4,5,8,10):
        import return_chain
        modules={Path(m.__file__).resolve() for m in tuple(sys.modules.values()) if getattr(m,"__file__",None)}
        modules={f for f in modules if f.is_relative_to(ROOT) and f.suffix==".py" and ".local" not in f.parts}
        modules.update((ROOT/"research/checkpoints/2026-12-03-cold-probe/build.py",ROOT/"research/checkpoints/2026-12-04-tx7-joint-irq/inputs.py"))
        binds.update((f,f) for f in modules)
        py.extend(str(n) for n in dict.fromkeys([HERE,W24,p.outer.W23,*sorted({f.parent for f in modules})]))
        for cache in (p.CACHE,p.outer.CACHE):
            for side in ("parent","selected","child"):
                for kind in ("CODE","DATA"):
                    f=cache/side/kind;binds.add((f,f))
    assets={"W25_ELF":(p.CACHE/"return.elf","/inputs/return.elf"),
            "W25_REFERENCE_ELF":(p.CACHE/"reference.elf","/inputs/reference.elf"),
            "W25_PARENT_CODE":(p.CACHE/"parent/CODE","/inputs/parent.code"),"W25_CHILD_CODE":(p.CACHE/"child/CODE","/inputs/child.code")}
    if role.name[:2] in ("09","11"):
        assets.update(W25_PARENT_DATA=(p.CACHE/"parent.data","/inputs/parent.data"),W25_CHILD_DATA=(p.CACHE/"child.data","/inputs/child.data"))
    if role.name.startswith("07-"):
        assets.update(W25_SELECTED_CODE=(p.CACHE/"selected/CODE","/inputs/selected.code"))
    if num==9:assets["W25_LOADER_CAPTURE"]=(p.CACHE/"loader-review","/inputs/captures")
    if num in (6,11):
        for f in (HERE/"reference.ld",HERE/"workers/06-stationary-source/put_reference.S",p.prior.previous.FW/"w19.h",ROOT/"firmware/source-lock.json"):
            binds.add((f,f))
    for src,dst in assets.values():binds.add((src,Path(dst)))
    libs=("/usr","/lib","/lib64","/bin","/etc/ld.so.cache","/etc/alternatives")
    args=["bwrap","--unshare-all","--die-with-parent","--new-session","--proc","/proc","--dev","/dev","--tmpfs","/tmp",
          *[v for f in libs for v in ("--ro-bind",f,f)],*[v for src,dst in sorted(binds) for v in ("--ro-bind",src,dst)],
          "--bind",out,"/out","--chdir","/role","/usr/bin/env","-i","HOME=/tmp","LC_ALL=C","PATH=/usr/bin:/bin","PYTHONPATH="+":".join(py),
          "W25_ACTUAL=1","W25_ROOT="+str(ROOT),"W25_HERE="+str(HERE),"W24_HERE="+str(W24),*[k+"="+v[1] for k,v in assets.items()],*env,*cmd]
    row=subprocess.run(args,timeout=timeout,text=True,capture_output=True)
    if row.returncode:raise ValueError((row.stdout+row.stderr)[-5500:])
    return row.stdout+row.stderr


def invoke(num,program,observations=None):
    role,=(HERE/"workers").glob(f"{num:02d}-*")
    with TemporaryDirectory(dir="/dev/shm") as tmp:
        out=Path(tmp)
        if observations is not None:(out/"observations.json").write_text(json.dumps(observations,separators=(",",":")))
        return json.loads(box(HERE,role,out,["python3","-B","-c",program]))


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("action",choices=("collect","qa"));ap.add_argument("waves",type=Path,nargs="*")
    ap.add_argument("--only",type=int,nargs="+");ap.add_argument("--partial",action="store_true");ap.add_argument("--write",action="store_true")
    a=ap.parse_args()
    if a.action=="collect":
        need(a.waves,"Missing actual API receipts")
        with patch.object(qa.collect,"HERE",HERE):r=qa.collect.collect(a.waves,not a.partial)
        if not a.partial:
            for role,row in r["workers"].items():
                need({f.name for f in (HERE/"workers"/role).iterdir() if f.is_file()}==set(row["files"]),"Unaccounted worker artifact")
            (HERE/"WORKERS.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
        print(len(r["workers"]),"completed workers,",r["confirmed_responses"],"confirmed direct API responses")
    else:
        with patch.object(qa,"box",box):r=qa.checks(HERE,a.only)
        need(not any(row.get("skipped",0) for row in r.values()),"A worker skipped qualification")
        if a.only:need(set(a.only)=={int(k[:2]) for k in r},"Missing requested worker")
        else:
            s=json.dumps(r,sort_keys=True,indent=2)+"\n";out=HERE/"QUALIFIED.json"
            if a.write:out.write_text(s)
            else:need(s==out.read_text(),"Different worker qualification")
