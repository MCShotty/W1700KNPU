"""Validate exact direct-API receipt chains, then run returned proposals on scoped read-only artifacts."""
import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from unittest.mock import patch
import scalar_pair as p
from scalar_pair import ROOT,HERE,W29,CACHE,sha,digest,need,get
from pool_workers import qa

def box(where,role,out,cmd,env=(),timeout=230):
    need(where==HERE and role.parent==HERE/"workers","Wrong worker sandbox")
    i=int(role.name[:2]);binds={(Path(n),Path(n)) for n in ("/usr","/bin","/lib","/lib64","/etc/ld.so.cache","/etc/alternatives")}
    scope=get(HERE/"SCOPES.json")[role.name]
    for name in ("FOLLOWUP_SCOPES","REPAIR_SCOPES","SUPPLEMENT_SCOPES"):
        f=HERE/(name+".json")
        if f.exists():scope=scope+get(f).get(role.name,[])
    binds.update((ROOT/f,ROOT/f) for f in scope if not f.startswith("@native/") and "/workers/"+role.name+"/" not in f)
    binds.update({(role,role),(role,Path("/role")),(p.FW,p.FW)})
    for d in (HERE,W29,p.prev.W28,p.prev.prev.W27,p.prev.prev.W26,p.prev.prev.w26.W25):
        for f in d.glob("*.json"):
            if f.stem in ("PAIR","BOOT","HOST","PROVIDER","DELIVERY","SCOPE","ORDERING","SOURCE","LINKED","PRODUCTION","EFFECTS","PCI","HOST_COMPLETION","LOADER","LOADER_OBS","ABI","WAIT","WIRE"):
                binds.add((f,f))
    assets={"W30_ELF":CACHE/"scalars.elf","W30_STOCK_ELF":CACHE/"stock.elf","W30_CHILD_CODE":CACHE/"child/CODE","W30_PARENT_CODE":CACHE/"parent/CODE","W30_SHIPPING_CODE":CACHE/"selected/CODE"}
    if (CACHE/"independent.elf").exists():assets["W30_REFERENCE_ELF"]=CACHE/"independent.elf"
    if i in (4,5) and (CACHE/"host-elf").exists():assets["W30_HOST_ELFS"]=CACHE/"host-elf"
    if i==7 and (CACHE/"scalar-registers.json").exists():assets["W30_REGISTERS"]=CACHE/"scalar-registers.json"
    if i==10 and (CACHE/"loader-prepost").exists():assets["W30_CAPTURE"]=CACHE/"loader-prepost"
    if i in (10,11) and (CACHE/"loader-prepost/repeated/CODE-copied.bin").exists():assets["W30_REPEAT_CODE"]=CACHE/"loader-prepost/repeated/CODE-copied.bin"
    binds.update((v,Path("/inputs")/k) for k,v in assets.items())
    args=["bwrap","--unshare-all","--new-session","--die-with-parent","--proc","/proc","--dev","/dev","--tmpfs","/tmp",
          *[v for s,d in sorted(binds) for v in ("--ro-bind",s,d)],"--bind",out,"/out","--chdir","/role","/usr/bin/env","-i",
          "HOME=/tmp","LC_ALL=C","PATH=/usr/bin:/bin","PYTHONPATH=/role","RISCV_PREFIX=riscv64-linux-gnu-","W30_HERE="+str(HERE),"W29_HERE="+str(W29),
          *[k+"=/inputs/"+k for k in assets],*env]
    if i==3:
        for label,src in (("proposal","/role/proposal.c"),("firmware",str(p.FW/"scalars.c"))):
            cc=subprocess.run([*args,"cc","-DW30_HOSTED","-std=c11","-Wall","-Wextra","-Werror","-O2","-shared","-fPIC","-Wl,-z,defs",src,"-o","/out/"+label+".so"],capture_output=True,text=True,timeout=45)
            need(cc.returncode==0,"Hosted scalar build: "+cc.stderr[-1100:])
        args.extend(["W30_PROPOSAL_LIB=/out/proposal.so","W30_FIRMWARE_LIB=/out/firmware.so"])
    r=subprocess.run([*args,*cmd],capture_output=True,text=True,timeout=timeout)
    if r.returncode:raise ValueError((r.stdout+r.stderr)[-4300:])
    return r.stdout+r.stderr

def checks(only,final,write):
    with patch.object(qa,"box",box):rows=qa.checks(HERE,only)
    need(not any(r.get("skipped") for r in rows.values()),"Skipped worker validation")
    if not final:return
    actual={}
    for name in rows:
        role=HERE/"workers"/name
        with TemporaryDirectory(dir="/dev/shm") as d:
            out=box(HERE,role,Path(d),["python3","-B","-c","import actual,json;print(json.dumps(actual.check(),sort_keys=True,separators=(',',':')))"])
            need(isinstance(json.loads(out),dict) and json.loads(out),"No actual-input result");actual[name]=dict(qualified=True,actual_check=sha(role/"actual.py"),result=digest(out.strip().encode()))
    if not only:
        for name,r in (("QUALIFIED",rows),("CHECKS",actual)):
            f=HERE/(name+".json");s=json.dumps(r,sort_keys=True,indent=2)+"\n"
            if write:f.write_text(s)
            else:need(f.read_text()==s,"Changed "+name)

if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("action",choices=("collect","qa","baseline"));ap.add_argument("waves",nargs="*",type=Path);ap.add_argument("--only",nargs="+",type=int)
    ap.add_argument("--write",action="store_true");ap.add_argument("--partial",action="store_true");a=ap.parse_args()
    if a.action=="collect":
        need(a.waves,"Missing private receipt roots")
        with patch.object(qa.collect,"HERE",HERE):r=qa.collect.collect(a.waves,not a.partial)
        if not a.partial:
            for k,v in r["workers"].items():need(set(v["files"])=={f.name for f in (HERE/"workers"/k).iterdir() if f.is_file()},"Unaccounted worker file")
            out=HERE/"WORKERS.json";s=json.dumps(r,sort_keys=True,indent=2)+"\n"
            if a.write:out.write_text(s)
            elif out.exists():need(s==out.read_text(),"Different worker receipts")
        print(len(r["workers"]),"submissions;",r["confirmed_responses"],"confirmed direct responses")
    else:checks(a.only,a.action=="qa",a.write)
