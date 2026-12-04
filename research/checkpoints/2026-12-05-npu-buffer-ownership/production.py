"""Rebuild the actual production selection in private tmpfs; never write its historical cache."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

from buffer_pair import HERE,ROOT,need,sha,get
sys.path.insert(0,str(HERE.with_name("2026-12-04-rx-order-pair")))
import run_pair


def run():
    c=run_pair.cold
    stock=run_pair.pair(run_pair.AREA/"selected-b")
    with TemporaryDirectory(dir=Path("/run/user")/str(os.getuid()),prefix="w22-selection-") as tmp:
        work=Path(tmp)/"logical";work.mkdir();(work/c.REL).mkdir(parents=True)
        def sandbox(args,writable):
            cmd=["bwrap","--unshare-all","--die-with-parent","--new-session","--ro-bind","/","/","--proc","/proc","--dev","/dev",
                 "--size",str(128<<20),"--tmpfs","/tmp","--bind" if writable else "--ro-bind",work,c.LOGICAL,
                 "--ro-bind",c.ORIG,c.LOGICAL/c.REL,"--ro-bind",c.ORIG,ROOT/".local/npu-quiescence/firmware",
                 "--chdir",ROOT,"/usr/bin/env","-i","HOME=/tmp","LC_ALL=C","PATH=/usr/local/bin:/usr/bin:/bin",
                 "PYTHONPATH="+":".join(str(ROOT/p) for p in ("tools","tests","tests/npu",".local/npu-reset/python-lib")),
                 "/usr/bin/python3","-B",*args]
            r=subprocess.run(cmd,capture_output=True,text=True,timeout=600)
            need(r.returncode==0,"Production comparison failed: "+(r.stdout+r.stderr)[-1400:])
            return r.stdout+r.stderr
        sandbox([ROOT/"tools/build_npu_pair.py","--output",c.LOGICAL/"checked-pair","--firmware-directory",c.LOGICAL/c.REL],True)
        fresh=work/"checked-pair";m=get(fresh/"manifest.json")
        need(m==get(stock/"manifest.json"),"Different selected manifest")
        pins={}
        for k,row in m["components"].items():
            f=Path(row["path"]).relative_to(c.LOGICAL/"checked-pair")
            need(sha(fresh/f)==sha(stock/f)==row["sha256"],"Different selected component: "+k)
            pins[k]=row["sha256"]
        raw={n:sha(fresh/n) for n in ("CODE.bin","DATA.bin","manifest.json")}
        need(len(pins)==23 and raw=={n:sha(stock/n) for n in raw} and raw["CODE.bin"]==get(HERE/"PAIR.json")["loader"]["rows"]["parent"]["copied"],
             "Different selected pair")
        log=sandbox([ROOT/"tests/npu/test_npu_image.py","--pair",c.LOGICAL/"checked-pair","--compare",stock,"-q"],False)
        count=re.search(r"^Ran (\d+) tests? in ",log,re.M)
        need(count and count[1]=="25" and re.search(r"^OK$",log,re.M) and "skipped" not in log,"Missing production image matrix")
    return dict(lock=sha(ROOT/"firmware/source-lock.json"),raw=raw,components=pins,linked_image_tests=25,
                experimental_selected=False,physical=False)


if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--write",action="store_true");a=p.parse_args()
    result=run();s=json.dumps(result,sort_keys=True,indent=2)+"\n";out=HERE/"PRODUCTION.json"
    if a.write:out.write_text(s)
    else:need(out.read_bytes()==s.encode(),"Production evidence differs")
    print("Rebuilt all 23 selected components; identical CODE, DATA and manifest; 25 linked-image tests passed")
