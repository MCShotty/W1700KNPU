"""Replay the eight valid, mixed-generation and corruption cases; retain measurements and full output digests."""
import argparse
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import return_pair as p
from return_pair import HERE,W24,CACHE,cold,need,get,sha,digest

BIN=cold.parent.BASE/"publication/gate-loader/test"
SRC=cold.parent.cold.SRC


def replay(out):
    current=get(HERE/"PAIR.json");previous=get(W24/"PAIR.json");measured={}
    need((sha(BIN),sha(SRC))==(previous["loader"]["binary"],previous["loader"]["kernel_source"]),"Wrong checked loader")
    rawdir=cold.parent.i["RAW"]
    inputs={"candidate":((CACHE/"child/CODE").read_bytes(),(CACHE/"child.data").read_bytes()),
            "previous":((CACHE/"parent/CODE").read_bytes(),(CACHE/"parent.data").read_bytes()),
            "comparison":((rawdir/"CODE.bin").read_bytes(),(rawdir/"DATA.bin").read_bytes())}
    pins={"candidate":current["loader"]["rows"]["candidate"],"previous":previous["loader"]["rows"]["candidate"],
          "comparison":previous["loader"]["rows"]["parent"]}
    for name,(c,d) in inputs.items():need((digest(c),digest(d))==(pins[name]["code"],pins[name]["data"]),"Unpinned pair "+name)
    corrupt=bytearray(inputs["candidate"][1]);corrupt[0x124]^=1;out.mkdir(mode=0o700,exist_ok=False)
    for label,cs,ds,rc in (("candidate","candidate","candidate",0),("previous","previous","previous",0),("repeated","candidate","candidate",0),
                            ("mixed-code","candidate","comparison",-22),("mixed-data","comparison","candidate",-22),
                            ("parent-code-new-data","previous","candidate",-22),("new-code-parent-data","candidate","previous",-22),
                            ("corrupt-data-payload","candidate","corrupt",-22)):
        sub=out/label;sub.mkdir();c=inputs[cs][0];d=bytes(corrupt) if ds=="corrupt" else inputs[ds][1]
        cp=sub/"CODE.bin";dp=sub/"DATA.bin";cp.write_bytes(c);dp.write_bytes(d)
        cmd=subprocess.run([BIN,cp,dp,sub,"nominal" if not rc else label,str(rc)],text=True,capture_output=True,check=True,
                           env=dict(os.environ,ASAN_OPTIONS="detect_leaks=1:detect_stack_use_after_return=1"),timeout=60)
        (sub/"row.json").write_text(cmd.stdout);m=json.loads(cmd.stdout)
        co=(sub/"CODE-copied.bin").read_bytes();dt=(sub/"DATA-published.bin").read_bytes()
        need(m["result"]==rc and m["requests"]==2,"Wrong loader result")
        if not rc:
            need(co==c and digest(dt)==pins[cs]["runtime_data"],"Wrong loader-initialized bytes")
            cold.parent.checker.nominal(c,d,co,dt)
        else:
            need(not any(m[k] for k in ("copies","io_reads","io_writes","module_pins","random_calls","published","exposed")) and
                 co==b"\xa5"*len(c) and dt==b"\xa5"*len(d),"Refusal touched I/O or destination buffers")
        measured[label]=dict(input_code=sha(cp),input_data=sha(dp),copied=digest(co),published_data=digest(dt),measurements=m)
    return dict(pair=sha(HERE/"PAIR.json"),previous=sha(W24/"PAIR.json"),observer=sha(BIN),source=sha(SRC),cases=measured,
                raw_data_descriptor_offset=cold.image.DESCRIPTOR_OFFSET,device_io="mocked by checked Linux C harness",physical=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");ap.add_argument("--export",type=Path);a=ap.parse_args()
    with TemporaryDirectory(dir="/dev/shm") as tmp:r=replay(a.export or Path(tmp)/"capture")
    s=json.dumps(r,sort_keys=True,indent=2)+"\n";out=HERE/"LOADER.json"
    if a.write:out.write_text(s)
    else:need(s==out.read_text(),"Loader measurements changed")
    print("All eight loader invocations remeasured using before/after buffer bytes")
