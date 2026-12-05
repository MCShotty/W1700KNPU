"""Verify direct Responses API receipt chains and exercise submissions against local captures in isolation."""
import argparse
import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import delivery_pair as p
from delivery_pair import HERE, ROOT, CACHE, W28, get, sha, digest, need
from pool_workers import qa

def box(where,role,out,cmd,env=(),timeout=240):
    need(where==HERE and role.parent==HERE/"workers","Incorrect qualification scope")
    idx=int(role.name[:2]);binds={(Path(x),Path(x)) for x in ("/usr","/bin","/lib","/lib64","/etc/ld.so.cache","/etc/alternatives")}
    scope=get(HERE/"SCOPES.json")[role.name]+get(HERE/"FOLLOWUP_SCOPES.json")[role.name]
    scope+=get(HERE/"COMPLETION_SCOPES.json").get(role.name,[])
    binds.update((ROOT/f,ROOT/f) for f in scope if not f.startswith("@native/") and "workers/"+role.name+"/" not in f)
    binds.update({(role,Path("/role")),(role,role),(p.FW,p.FW)})
    # Reports may cross-reference earlier generations, but the checkout and device data are not mounted.
    for d in (HERE,W28,p.prev.W27,p.prev.W26,p.prev.w26.W25,p.prev.w26.prev.W24):
        for f in d.glob("*.json"):
            if f.stem in ("PAIR","SOURCE","LINKED","ORDERING","BOOT","WAIT","DELIVERY","PROVIDER","ABI","WIRE","LOADER","LOADER_OBS","PRODUCTION","PHASES","CHRONOLOGY","CAPACITY","BOOT_EFFECTS","CALLERS"):
                binds.add((f,f))
    assets={"W29_ELF":CACHE/"callbacks.elf","W29_STOCK_ELF":CACHE/"stock.elf","W29_REFERENCE_ELF":CACHE/"independent.elf",
            "W29_PARENT_CODE":CACHE/"parent/CODE","W29_CHILD_CODE":CACHE/"child/CODE","W29_SHIPPING_CODE":CACHE/"selected/CODE"}
    if idx in (3,5,7,8):assets["W29_PACKETS"]=CACHE/"callback-packets.json"
    if idx in (6,7):assets["W29_REGISTERS"]=CACHE/"callback-registers.json"
    if idx==4:assets["W29_PROVIDER_ELF"]=CACHE/"provider.elf"
    if idx==10:assets["W29_CAPTURE"]=CACHE/"loader-prepost"
    binds.update((v,Path("/inputs")/k) for k,v in assets.items())
    base=["bwrap","--unshare-all","--new-session","--die-with-parent","--proc","/proc","--dev","/dev","--tmpfs","/tmp",
          *[v for s,d in sorted(binds) for v in ("--ro-bind",s,d)],"--bind",out,"/out","--chdir","/role","/usr/bin/env","-i",
          "HOME=/tmp","LC_ALL=C","PATH=/usr/bin:/bin","PYTHONPATH=/role","RISCV_PREFIX=riscv64-linux-gnu-","W29_HERE="+str(HERE),
          "W28_HERE="+str(W28),"W27_HERE="+str(p.prev.W27),"W26_HERE="+str(p.prev.W26),*[k+"=/inputs/"+k for k in assets],*env]
    if idx==3:
        for name,src in (("proposal","/role/proposal.c"),("firmware",str(p.FW/"snapshot.c"))):
            r=subprocess.run([*base,"cc","-std=c11","-O2","-Wall","-Wextra","-Werror","-shared","-fPIC","-Wl,-z,defs",src,"-o","/out/"+name+".so"],capture_output=True,text=True,timeout=45)
            need(r.returncode==0,"Hosted reader compiler: "+r.stderr[-900:])
        base.extend(["W29_PROPOSAL_LIB=/out/proposal.so","W29_FIRMWARE_LIB=/out/firmware.so"])
        if list(cmd[:4])==["python3","-B","-m","unittest"]:
            setup=("import test_kernels as t,unittest as u,sys;from pathlib import Path;"
                   "t.HostedTests.proposal_path=Path('/out/proposal.so');t.HostedTests.canonical_path=Path('/out/firmware.so');"
                   "s=u.defaultTestLoader.discover('/role',pattern='test*.py');sys.exit(not u.TextTestRunner().run(s).wasSuccessful())")
            cmd=["python3","-B","-c",setup]
    res=subprocess.run([*base,*cmd],capture_output=True,text=True,timeout=timeout)
    if res.returncode:raise ValueError((res.stdout+res.stderr)[-5200:])
    return res.stdout+res.stderr

def qualify(only,write):
    with patch.object(qa,"box",box):rows=qa.checks(HERE,only)
    need(not any(x.get("skipped") for x in rows.values()),"Skipped verification cases")
    actual={}
    for name in sorted(rows):
        role=HERE/"workers"/name
        with TemporaryDirectory(dir="/dev/shm") as td:
            s=box(HERE,role,Path(td),["python3","-B","-c","import actual,json;print(json.dumps(actual.check(),sort_keys=True,separators=(',',':')))"]);v=json.loads(s)
            need(isinstance(v,dict) and v,"Actual check returned no evidence")
            actual[name]=dict(result=digest(s.strip().encode()),actual_check=sha(role/"actual.py"),qualified=True)
    if not only:
        for key,r in (("QUALIFIED",rows),("CHECKS",actual)):
            f=HERE/(key+".json");v=json.dumps(r,sort_keys=True,indent=2)+"\n"
            if write:f.write_text(v)
            else:need(f.read_text()==v,"Different "+key)
    return rows

if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("action",choices=("collect","qa","baseline"));ap.add_argument("waves",nargs="*",type=Path)
    ap.add_argument("--only",nargs="+",type=int);ap.add_argument("--partial",action="store_true");ap.add_argument("--write",action="store_true");a=ap.parse_args()
    if a.action=="collect":
        need(a.waves,"No private receipt roots")
        with patch.object(qa.collect,"HERE",HERE):r=qa.collect.collect(a.waves,not a.partial)
        if not a.partial:
            for role,row in r["workers"].items():
                need(set(row["files"])=={x.name for x in (HERE/"workers"/role).iterdir() if x.is_file()},"Unaccounted worker artifact: "+role)
            out=HERE/"WORKERS.json";s=json.dumps(r,sort_keys=True,indent=2)+"\n"
            if a.write:out.write_text(s)
            elif out.exists():need(out.read_text()==s,"Different worker chain")
        print(len(r["workers"]),"submissions;",r["confirmed_responses"],"confirmed direct API responses")
    elif a.action=="baseline":
        with patch.object(qa,"box",box):rows=qa.checks(HERE,a.only)
        need(not any(x.get("skipped") for x in rows.values()),"Skipped baseline cases")
    else:qualify(a.only,a.write)
