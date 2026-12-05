"""Isolated qualification of the twelve direct API submissions and their private receipt chain."""
import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from unittest.mock import patch
import setup_pair as p
from setup_pair import HERE,ROOT,W27,W26,CACHE,get,need,sha
from pool_workers import qa


def box(where,role,out,cmd,env=(),timeout=240):
    need(where==HERE and role.parent==HERE/"workers","Incorrect qualification role")
    binds={(Path(n),Path(n)) for n in ("/usr","/bin","/lib","/lib64","/etc/ld.so.cache","/etc/alternatives")}
    scope=get(HERE/"SCOPES.json")[role.name]
    extra=HERE/"FOLLOWUP_SCOPES.json"
    if extra.exists():scope=scope+get(extra).get(role.name,[])
    binds.update((ROOT/f,ROOT/f) for f in scope if not f.startswith("@native/"))
    binds.update({(role,Path("/role")),(role,role),(p.prior.previous.FW,Path("/shared")),(p.FW,p.FW)})
    if role.name.startswith("05-"):binds.add((HERE/"host_bus.c",Path("/host_bus.c")))
    if role.name.startswith("11-"):
        binds.add((ROOT/"firmware/source-lock.json",ROOT/"firmware/source-lock.json"))
        for d in (p.w26.W25,p.w26.prev.W24):
            for n in ("PAIR","ORDERING"):
                f=d/(n+".json");binds.add((f,f))
    for d,names in ((HERE,("PAIR","BOOT","LEAF","SOURCE","LINKED","ORDERING","LOADER","LOADER_OBS","PRODUCTION","PHASES","WAIT","CHRONOLOGY","COMPOSE")),
                    (W27,("PAIR","BOOT","ORDERING","LOADER","LOADER_OBS","CALLERS")),(W26,("PAIR","BOOT","CAPACITY","BOOT_EFFECTS"))):
        for n in names:
            f=d/(n+".json")
            if f.exists():binds.add((f,f))
    assets={"W28_ELF":CACHE/"setup.elf","W28_PARENT_CODE":CACHE/"parent/CODE","W28_CHILD_CODE":CACHE/"child/CODE",
            "W28_SELECTED_CODE":CACHE/"selected/CODE","W28_REFERENCE_ELF":CACHE/"stock-reference.elf","W28_PARENT_ELF":CACHE/"parent-reference.elf"}
    if (CACHE/"leaf-reference.elf").exists():assets["W28_LEAF_ELF"]=CACHE/"leaf-reference.elf"
    if role.name.startswith("07-") and (CACHE/"cold-registers.json").exists():assets["W28_REGISTERS"]=CACHE/"cold-registers.json"
    if role.name.startswith("10-") and (CACHE/"loader-prepost").is_dir():assets["W28_CAPTURE"]=CACHE/"loader-prepost"
    if role.name.startswith("11-"):
        for side in ("selected","parent","child"):
            assets["W28_"+side.upper()+"_RAW_DATA"]=(p.cold.parent.i["RAW"]/"DATA.bin") if side=="selected" else CACHE/(side+".data")
            assets["W28_"+side.upper()+"_RUNTIME_DATA"]=CACHE/side/"DATA"
    binds.update((v,Path("/inputs")/k) for k,v in assets.items())
    args=["bwrap","--unshare-all","--die-with-parent","--new-session","--proc","/proc","--dev","/dev","--tmpfs","/tmp",
          *[v for s,d in sorted(binds) for v in ("--ro-bind",s,d)],"--bind",out,"/out","--chdir","/role","/usr/bin/env","-i",
          "HOME=/tmp","LC_ALL=C","PATH=/usr/bin:/bin","PYTHONPATH=/role","W28_HERE="+str(HERE),"W27_HERE="+str(W27),"W26_HERE="+str(W26),
          *[k+"=/inputs/"+k for k in assets],*env]
    if role.name.startswith("05-"):
        flags=["cc","-std=c11","-O2","-Wall","-Wextra","-Werror","-shared","-fPIC","-Wl,-z,defs"]
        for units in (["-DW28_HOSTED","/role/setup_proposal.c","-o","/out/proposal.so"],
                      ["-DW19_HOSTED","-I/shared",str(p.FW/"setup.c"),"/host_bus.c","-o","/out/firmware.so"]):
            cc=subprocess.run([*args,*flags,*units],capture_output=True,text=True,timeout=60);need(cc.returncode==0,"Hosted compiler: "+cc.stderr[-1600:])
        args.extend(["W28_HOSTED_LIB=/out/proposal.so","W28_FIRMWARE_LIB=/out/firmware.so"])
    r=subprocess.run([*args,*cmd],capture_output=True,text=True,timeout=timeout)
    if r.returncode:raise ValueError((r.stdout+r.stderr)[-6000:])
    return r.stdout+r.stderr


def invoke(n,code):
    role,=(HERE/"workers").glob(f"{n:02d}-*")
    with TemporaryDirectory(dir="/dev/shm") as t:return json.loads(box(HERE,role,Path(t),["python3","-B","-c",code]))


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("action",choices=("collect","qa"));ap.add_argument("waves",nargs="*",type=Path)
    ap.add_argument("--only",type=int,nargs="+");ap.add_argument("--partial",action="store_true");ap.add_argument("--write",action="store_true");a=ap.parse_args()
    if a.action=="collect":
        need(a.waves,"Missing private API inputs")
        with patch.object(qa.collect,"HERE",HERE):r=qa.collect.collect(a.waves,not a.partial)
        if not a.partial:
            for role,row in r["workers"].items():
                need(set(row["files"])=={x.name for x in (HERE/"workers"/role).iterdir() if x.is_file()},"Extra worker artifacts")
            (HERE/"WORKERS.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
        print(len(r["workers"]),"submitted;",r["confirmed_responses"],"confirmed direct API responses")
    else:
        with patch.object(qa,"box",box):r=qa.checks(HERE,a.only)
        need(not any(x.get("skipped",0) for x in r.values()),"Unqualified skipped tests")
        if not a.only:
            out=HERE/"QUALIFIED.json";s=json.dumps(r,sort_keys=True,indent=2)+"\n"
            if a.write:out.write_text(s)
            else:need(out.read_text()==s,"Different reviewer qualification")
