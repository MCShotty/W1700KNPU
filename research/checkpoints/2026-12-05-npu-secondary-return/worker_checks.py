"""Validate the submitted direct-API receipt chain, then run worker code in isolated, read-only guests."""
import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from unittest.mock import patch
import secondary_pair as p
from secondary_pair import HERE,ROOT,W26,need,sha,get
from pool_workers import qa


def box(where,role,out,cmd,env=(),timeout=240):
    need(where==HERE and role.parent==HERE/"workers","Unexpected reviewer scope")
    common={Path(f) for f in ("/usr","/bin","/lib","/lib64","/etc/ld.so.cache","/etc/alternatives")}
    binds={(k,k) for k in common}
    binds.update({(role,Path("/role")),(p.prior.previous.FW,Path("/shared"))})
    allowed=get(HERE/"SCOPES.json")[role.name]+get(HERE/"FOLLOWUP_SCOPES.json").get(role.name,[])
    binds.update((ROOT/x,ROOT/x) for x in allowed if not x.startswith("@native/"))
    for d,names in ((HERE,("PAIR","RETURN","PREFIX","PREFIX_FULL","DUAL","CALLERS","BOOT","LOADER","LOADER_OBS","SOURCE","LINKED","ORDERING","HISTORIES")),
                    (W26,("PAIR","LOADER","LOADER_OBS","SECONDARY_HOOKS","BOOT","CAPACITY","ORDERING"))):
        for n in names:
            k=d/(n+".json")
            if k.is_file():binds.add((k,k))
    assets={"W27_ELF":p.CACHE/"put.elf","W27_PARENT_CODE":p.CACHE/"parent/CODE","W27_CHILD_CODE":p.CACHE/"child/CODE"}
    if (p.CACHE/"reference.elf").exists():assets["W27_REFERENCE_ELF"]=p.CACHE/"reference.elf"
    if role.name.startswith("10-") and (p.CACHE/"loader-prepost").exists():assets["W27_CAPTURE"]=p.CACHE/"loader-prepost"
    if int(role.name[:2]) in (3,5,6,7,8,11,12) and (p.CACHE/"reviewer-inputs/index.json").is_file():assets["W27_REPLAY"]=p.CACHE/"reviewer-inputs"
    if role.name.startswith("04-"):assets["W27_SELECTED_CODE"]=p.CACHE/"selected/CODE"
    binds.update((v,Path("/inputs")/k) for k,v in assets.items())
    args=["bwrap","--unshare-all","--die-with-parent","--new-session","--proc","/proc","--dev","/dev","--tmpfs","/tmp",
          *[v for src,dst in sorted(binds) for v in ("--ro-bind",src,dst)],"--bind",out,"/out","--chdir","/role","/usr/bin/env","-i",
          "HOME=/tmp","LC_ALL=C","PATH=/usr/bin:/bin","PYTHONPATH=/role","W27_HERE="+str(HERE),"W26_HERE="+str(W26),
          *[k+"=/inputs/"+k for k in assets],*env,*cmd]
    r=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
    if r.returncode:raise ValueError((r.stdout+r.stderr)[-5200:])
    return r.stdout+r.stderr


def invoke(n,code,observation=None):
    role,=(HERE/"workers").glob(f"{n:02d}-*")
    with TemporaryDirectory(dir="/dev/shm") as t:
        d=Path(t)
        if observation is not None:(d/"observation.json").write_text(json.dumps(observation,separators=(",",":")))
        return json.loads(box(HERE,role,d,["python3","-B","-c",code]))


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("action",choices=("collect","qa"));ap.add_argument("waves",type=Path,nargs="*")
    ap.add_argument("--only",type=int,nargs="+");ap.add_argument("--partial",action="store_true");ap.add_argument("--write",action="store_true");a=ap.parse_args()
    if a.action=="collect":
        need(a.waves,"Missing private source receipts")
        with patch.object(qa.collect,"HERE",HERE):r=qa.collect.collect(a.waves,not a.partial)
        if not a.partial:
            for role,row in r["workers"].items():
                need({x.name for x in (HERE/"workers"/role).iterdir() if x.is_file()}==set(row["files"]),"Unaccounted proposal")
            (HERE/"WORKERS.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
        print(len(r["workers"]),"submitted;",r["confirmed_responses"],"direct API responses")
    else:
        with patch.object(qa,"box",box):r=qa.checks(HERE,a.only)
        need(not any(x.get("skipped",0) for x in r.values()),"Skipped worker checks")
        if not a.only:
            out=HERE/"QUALIFIED.json";s=json.dumps(r,sort_keys=True,indent=2)+"\n"
            if a.write:out.write_text(s)
            else:need(s==out.read_text(),"Worker qualification changed")
