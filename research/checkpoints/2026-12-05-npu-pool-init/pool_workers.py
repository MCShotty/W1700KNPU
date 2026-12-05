"""Independent direct-API receipts and qualification in a networkless, read-only worker sandbox."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
import pool_pair as p
from pool_pair import HERE,W25,ROOT,get,need
import return_workers as previous
qa=previous.qa


def box(where,role,out,cmd,env=(),timeout=240):
    need(where==HERE and role.parent==HERE/"workers","Wrong qualification scope")
    f=HERE/"FOLLOWUP_SCOPES.json";scope=get(HERE/"SCOPES.json")[role.name]+(get(f).get(role.name,[]) if f.exists() else [])
    binds={(ROOT/s,ROOT/s) for s in scope if not s.startswith("@native/") and not s.startswith(".local/")}
    for dic,names in ((HERE,("PAIR","BOOT","RESET","PREFIX","HANDOFF","SOURCE","LOADER","LOADER_OBS","LINKED","ORDERING","PRODUCTION","BOOT_EFFECTS","CAPACITY","SECONDARY_HOOKS")),
                      (W25,("PAIR","BOOT","ORDERING","LOADER","REFERENCE","RETURN","PRODUCTION")),(p.prev.W24,("PAIR","BOOT"))):
        for n in names:
            k=dic/(n+".json")
            if k.is_file():binds.add((k,k))
    binds.update({(role,Path("/role")),(role,role),(p.FW,p.FW),(ROOT/".local/npu-reset/python-lib",Path("/pylib"))})
    num=int(role.name[:2]);py=["/role","/pylib"]
    if num in (5,6,7,9,11,12):
        import pool_reset
        paths={Path(m.__file__).resolve() for m in tuple(sys.modules.values()) if getattr(m,"__file__",None)}
        paths={m for m in paths if m.is_relative_to(ROOT) and m.suffix==".py" and ".local" not in m.parts}
        paths.update((ROOT/"research/checkpoints/2026-12-03-cold-probe/build.py",ROOT/"research/checkpoints/2026-12-04-tx7-joint-irq/inputs.py"))
        binds.update((m,m) for m in paths)
        py.extend(str(v) for v in dict.fromkeys([HERE,W25,p.prev.W24,p.prev.outer.W23,*sorted({m.parent for m in paths})]))
        for side in ("parent","child","selected"):
            for key in ("CODE","DATA"):
                k=p.CACHE/side/key;binds.add((k,k))
    assets={"W26_ELF":(p.CACHE/"pool.elf","/inputs/pool.elf"),"W26_PARENT_CODE":(p.CACHE/"parent/CODE","/inputs/parent.code"),
            "W26_CHILD_CODE":(p.CACHE/"child/CODE","/inputs/child.code")}
    for role_no,label in ((2,"reinit"),(3,"boot")):
        k=p.CACHE/(label+"-reference.elf")
        if k.is_file() and num in (1,role_no):
            assets["W26_"+label.upper()+"_REFERENCE_ELF"]=(k,"/inputs/"+label+"-reference.elf")
    if num==4:assets["W26_SELECTED_CODE"]=(p.CACHE/"selected/CODE","/inputs/selected.code")
    if num==10 and (p.CACHE/"loader-prepost").is_dir():assets["W26_LOADER_CAPTURE"]=(p.CACHE/"loader-prepost","/inputs/capture")
    binds.update((src,Path(dst)) for src,dst in assets.values())
    base=("/usr","/bin","/lib","/lib64","/etc/ld.so.cache","/etc/alternatives")
    args=["bwrap","--unshare-all","--die-with-parent","--new-session","--proc","/proc","--dev","/dev","--tmpfs","/tmp",
          *[v for f in base for v in ("--ro-bind",f,f)],*[v for src,dst in sorted(binds) for v in ("--ro-bind",src,dst)],
          "--bind",out,"/out","--chdir","/role","/usr/bin/env","-i","HOME=/tmp","LC_ALL=C","PATH=/usr/bin:/bin","PYTHONPATH="+":".join(py),
          "W26_ACTUAL=1","W26_ROOT="+str(ROOT),"W26_HERE="+str(HERE),"W25_HERE="+str(W25),*[k+"="+v[1] for k,v in assets.items()],*env,*cmd]
    proc=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
    if proc.returncode:raise ValueError((proc.stdout+proc.stderr)[-6500:])
    return proc.stdout+proc.stderr


def invoke(number,code,extra=None):
    role,=(HERE/"workers").glob(f"{number:02d}-*")
    with TemporaryDirectory(dir="/dev/shm") as tmp:
        d=Path(tmp)
        if extra is not None:(d/"observations.json").write_text(json.dumps(extra,separators=(",",":")))
        return json.loads(box(HERE,role,d,["python3","-B","-c",code]))


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("action",choices=("collect","qa"));ap.add_argument("waves",type=Path,nargs="*")
    ap.add_argument("--only",type=int,nargs="+");ap.add_argument("--partial",action="store_true");ap.add_argument("--write",action="store_true")
    a=ap.parse_args()
    if a.action=="collect":
        need(a.waves,"Missing private API receipts")
        with patch.object(qa.collect,"HERE",HERE):r=qa.collect.collect(a.waves,not a.partial)
        if not a.partial:
            for role,row in r["workers"].items():
                need({x.name for x in (HERE/"workers"/role).iterdir() if x.is_file()}==set(row["files"]),"Unaccounted worker files")
            (HERE/"WORKERS.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
        print(len(r["workers"]),"submitted;",r["confirmed_responses"],"confirmed direct API responses")
    else:
        with patch.object(qa,"box",box):r=qa.checks(HERE,a.only)
        need(not any(v.get("skipped",0) for v in r.values()),"Skipped worker qualification")
        if a.only:need({int(k[:2]) for k in r}==set(a.only),"Missing requested worker")
        else:
            s=json.dumps(r,sort_keys=True,indent=2)+"\n";dst=HERE/"QUALIFIED.json"
            if a.write:dst.write_text(s)
            else:need(s==dst.read_text(),"Different worker qualification")
