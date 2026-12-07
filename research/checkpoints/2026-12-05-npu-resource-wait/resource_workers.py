"""Check direct-model request chains and execute returned programs against only their local inputs."""
import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from unittest.mock import patch
import wait_pair as p
from wait_pair import ROOT,HERE,W30,W29,W28,CACHE,need,sha,digest,get
from pool_workers import qa

def box(where,role,out,cmd,env=(),timeout=240):
    need(where==HERE and role.parent==HERE/"workers","Wrong offline qualification role");i=int(role.name[:2])
    binds={(Path(v),Path(v)) for v in ("/usr","/bin","/lib","/lib64","/etc/ld.so.cache","/etc/alternatives")}
    scope=get(HERE/"SCOPES.json")[role.name]
    for name in ("FOLLOWUP_SCOPES","REPAIR_SCOPES"):
        f=HERE/(name+".json")
        if f.exists():scope=scope+get(f).get(role.name,[])
    binds.update((ROOT/f,ROOT/f) for f in scope if not f.startswith("@native/") and "/workers/"+role.name+"/" not in f)
    binds.update({(role,role),(role,Path("/role")),(p.FW,p.FW)})
    names=("PAIR","SOURCE","LINKED","ORDERING","PRODUCTION","LOADER","LOADER_OBS","INVENTORY","TOGETHER","STAGGERED","CASES","CONSUMPTION","GUEST","HOST","SESSION","BOOT","PCI","RESOURCES","OUTER_BOUNDARY","EFFECTS","WAIT","HOST_COMPLETION")
    v=p.prev.prev.prev
    for d in (HERE,W30,W29,W28,v.W27,v.W26,v.w26.W25):
        for n in names:
            f=d/(n+".json")
            if f.is_file():binds.add((f,f))
    assets={"W31_PARENT_CODE":CACHE/"parent/CODE","W31_CHILD_CODE":CACHE/"child/CODE","W31_SHIPPING_CODE":CACHE/"selected/CODE",
            "W31_ELF":CACHE/"wait.elf","W31_STOCK_ELF":CACHE/"stock.elf","W31_REFERENCE_ELF":CACHE/"independent.elf"}
    if i in (10,11):assets["W31_REPEAT_CODE"]=CACHE/"loader-prepost/repeated/CODE-copied.bin"
    if i==10:assets["W31_CAPTURE"]=CACHE/"loader-prepost"
    if i in (4,5):assets["W31_HOST_ELFS"]=p.prev.CACHE/"host-elf"
    for plan in ("together","staggered"):
        if i==7:assets["W31_"+plan.upper()+"_REGISTERS"]=CACHE/(plan+"-registers.json")
        if i in (6,8,9):assets["W31_"+plan.upper()+"_OBSERVATIONS"]=CACHE/(plan+"-observations.json")
    assets={k:v for k,v in assets.items() if v.exists()};binds.update((v,Path("/inputs")/k) for k,v in assets.items())
    args=["bwrap","--unshare-all","--new-session","--die-with-parent","--proc","/proc","--dev","/dev","--tmpfs","/tmp",
          *[v for s,d in sorted(binds) for v in ("--ro-bind",s,d)],"--bind",out,"/out","--chdir","/role","/usr/bin/env","-i",
          "HOME=/tmp","LC_ALL=C","PATH=/usr/bin:/bin","PYTHONPATH=/role","RISCV_PREFIX=riscv64-linux-gnu-","W31_HERE="+str(HERE),"W30_HERE="+str(W30),
          *[k+"=/inputs/"+k for k in assets],*env]
    if i==3:
        for label,src in (("proposal","/role/proposal.c"),("firmware",str(p.FW/"resident.c"))):
            f=subprocess.run([*args,"cc","-DW31_HOSTED","-std=c11","-Wall","-Wextra","-Werror","-O2","-shared","-fPIC","-Wl,-z,defs",src,"-o","/out/"+label+".so"],capture_output=True,text=True,timeout=50)
            need(f.returncode==0,"Hosted reader build: "+f.stderr[-900:])
        args.extend(["W31_PROPOSAL_LIB=/out/proposal.so","W31_FIRMWARE_LIB=/out/firmware.so"])
    res=subprocess.run([*args,*cmd],capture_output=True,text=True,timeout=timeout)
    if res.returncode:raise ValueError((res.stdout+res.stderr)[-4200:])
    return res.stdout+res.stderr

def run(only,baseline,write):
    with patch.object(qa,"box",box):rows=qa.checks(HERE,only)
    need(not any(r.get("skipped") for r in rows.values()),"Skipped tests in requested role")
    if baseline:return
    out={}
    for name in rows:
        role=HERE/"workers"/name
        with TemporaryDirectory(dir="/dev/shm") as d:
            text=box(HERE,role,Path(d),["python3","-B","-c","import json,actual;print(json.dumps(actual.check(),sort_keys=True,separators=(',',':')))"]);v=json.loads(text)
            need(isinstance(v,dict) and v,"No actual-input evidence");out[name]=dict(qualified=True,actual_check=sha(role/"actual.py"),result=digest(text.strip().encode()))
    if not only:
        for n,v in (("QUALIFIED",rows),("CHECKS",out)):
            f=HERE/(n+".json");s=json.dumps(v,sort_keys=True,indent=2)+"\n"
            if write:f.write_text(s)
            else:need(f.read_text()==s,"Changed "+n)

if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("action",choices=("collect","baseline","qa"));ap.add_argument("waves",nargs="*",type=Path)
    ap.add_argument("--only",nargs="+",type=int);ap.add_argument("--partial",action="store_true");ap.add_argument("--write",action="store_true");a=ap.parse_args()
    if a.action=="collect":
        need(a.waves,"Missing direct API receipts")
        with patch.object(qa.collect,"HERE",HERE):r=qa.collect.collect(a.waves,not a.partial)
        if not a.partial:
            for k,v in r["workers"].items():need(set(v["files"])=={f.name for f in (HERE/"workers"/k).iterdir() if f.is_file()},"Unaccounted submission")
            f=HERE/"WORKERS.json";s=json.dumps(r,sort_keys=True,indent=2)+"\n"
            if a.write:f.write_text(s)
            elif f.exists():need(f.read_text()==s,"Different worker histories")
        print(len(r["workers"]),"submissions;",r["confirmed_responses"],"confirmed direct API responses")
    else:run(a.only,a.action=="baseline",a.write)
