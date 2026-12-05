"""Capture all eight independent Linux loader invocations for the worker byte-snapshot verifier."""
import argparse
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import outer_pair as p
from outer_pair import CACHE,HERE,W23,cold,get,sha,digest,need

ROOTS=cold.parent.i["RAW"]
BIN=cold.parent.BASE/"publication/gate-loader/test"
SOURCE=cold.parent.cold.SRC


def replay(out):
    r=get(HERE/"PAIR.json");old=get(W23/"FULL_PAIR.json")
    need((sha(BIN),sha(SOURCE))==(old["loader"]["binary"],old["loader"]["kernel_source"]),"Not the original checked driver")
    raw={"candidate":((CACHE/"child/CODE").read_bytes(),(CACHE/"child.data").read_bytes()),
         "previous":((CACHE/"parent/CODE").read_bytes(),(CACHE/"parent.data").read_bytes()),
         "comparison":((ROOTS/"CODE.bin").read_bytes(),(ROOTS/"DATA.bin").read_bytes())}
    pins={"candidate":r["loader"]["rows"]["candidate"],"previous":old["loader"]["rows"]["candidate"],
          "comparison":old["loader"]["rows"]["parent"]}
    for name,(c,d) in raw.items():need((digest(c),digest(d))==(pins[name]["code"],pins[name]["data"]),"Unpinned loader inputs")
    damaged=bytearray(raw["candidate"][1]);damaged[0x124]^=1
    cases={"candidate":("candidate","candidate",0),"previous":("previous","previous",0),"repeated":("candidate","candidate",0),
           "mixed-code":("candidate","comparison",-22),"mixed-data":("comparison","candidate",-22),
           "corrupt-data-payload":("candidate","damaged",-22),"parent-code-new-data":("previous","candidate",-22),
           "new-code-parent-data":("candidate","previous",-22)}
    out.mkdir(mode=0o700,exist_ok=False);result={}
    for label,(cs,ds,rc) in cases.items():
        sub=out/label;sub.mkdir();cb=raw[cs][0];db=bytes(damaged) if ds=="damaged" else raw[ds][1]
        c=sub/"CODE.bin";d=sub/"DATA.bin";c.write_bytes(cb);d.write_bytes(db)
        call=subprocess.run([BIN,c,d,sub,"nominal" if not rc else label,str(rc)],text=True,capture_output=True,check=True,timeout=60,
                            env=dict(os.environ,ASAN_OPTIONS="detect_leaks=1:detect_stack_use_after_return=1"))
        row=json.loads(call.stdout);(sub/"row.json").write_text(call.stdout)
        co=(sub/"CODE-copied.bin").read_bytes();dt=(sub/"DATA-published.bin").read_bytes()
        if rc==0:
            need(co==cb and digest(dt)==pins[cs]["runtime_data"],"Wrong copied bytes or independently pinned initialized DATA")
            cold.parent.checker.nominal(cb,db,co,dt)
        else:
            need(not any(row[k] for k in ("copies","io_reads","io_writes","module_pins","exposed","published","random_calls")) and
                 co==b"\xa5"*len(cb) and dt==b"\xa5"*len(db),"Refused generation touched loader output")
        need(row["result"]==rc,"Unexpected loader outcome")
        result[label]=dict(input_code=sha(c),input_data=sha(d),copied=digest(co),published_data=digest(dt),measurements=row)
    return dict(pair=sha(HERE/"PAIR.json"),previous=sha(W23/"FULL_PAIR.json"),observer=sha(BIN),source=sha(SOURCE),
                raw_data_descriptor_offset=cold.image.DESCRIPTOR_OFFSET,cases=result,device_io="mocked by checked Linux C harness",physical=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--export",type=Path);ap.add_argument("--write",action="store_true");a=ap.parse_args()
    with TemporaryDirectory(dir="/dev/shm") as tmp:
        r=replay(a.export or Path(tmp)/"snapshots")
    s=json.dumps(r,sort_keys=True,indent=2)+"\n";f=HERE/"LOADER.json"
    if a.write:f.write_text(s)
    else:need(f.read_text()==s,"Different loader snapshot measurements")
    print("Eight fresh Linux loader runs verified against raw inputs and post-run bytes")
