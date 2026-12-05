"""Photograph both destination buffers at entry to the pinned host loader, then run it normally."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import pool_pair as p
from pool_pair import HERE,ROOT,W25,CACHE,need,sha,get
import return_loader as old

GDB_ROOT=ROOT/".local/npu-pool-tools/gdb-17"
GUARD=16
FILES={"input_code":"CODE.bin","before_code":"CODE-before.bin","copied":"CODE-copied.bin",
       "input_data":"DATA.bin","before_data":"DATA-before.bin","published_data":"DATA-published.bin"}


def run(out,gdb=None,*,generation="w26"):
    native=get(HERE/"LOADER.json");need(sha(old.BIN)==native["observer"] and sha(old.SRC)==native["source"],"Different checked loader")
    debugger=Path(gdb or (shutil.which("gdb") or GDB_ROOT/"usr/bin/gdb")).resolve(strict=True)
    env=dict(os.environ,LC_ALL="C",DEBUGINFOD_URLS="",ASAN_OPTIONS="detect_leaks=0:detect_stack_use_after_return=1")
    if debugger.is_relative_to(GDB_ROOT):env["LD_LIBRARY_PATH"]=str(GDB_ROOT/"usr/lib/x86_64-linux-gnu")
    out.mkdir(mode=0o700,exist_ok=False);cases={}
    for serial,(label,expected) in enumerate(sorted(native["cases"].items()),1):
        dest=out/label;dest.mkdir();inputs=CACHE/"loader-review"/label
        for n,k in (("CODE.bin","input_code"),("DATA.bin","input_data")):
            need(sha(inputs/n)==expected[k],"Wrong input "+n);shutil.copyfile(inputs/n,dest/n)
        n=(dest/"CODE.bin").stat().st_size;m=(dest/"DATA.bin").stat().st_size;rc=expected["measurements"]["result"]
        commands=["set pagination off","set confirm off","set debuginfod enabled off","set auto-load off","set disable-randomization off",
                  "tbreak airoha_npu_run_firmware","run",
                  'printf "W26_ENTRY %u %u %u %u\\n", requests, copies, io_reads, io_writes',
                  f"dump binary memory CODE-before.bin &code_memory[{GUARD}] &code_memory[{GUARD+n}]",
                  f"dump binary memory DATA-before.bin &data_memory[{GUARD}] &data_memory[{GUARD+m}]",
                  "continue",'printf "W26_EXIT %d\\n", $_exitcode']
        cmd=[debugger,"-nx","-nh","-batch",*[v for ex in commands for v in ("-ex",ex)],"--args",old.BIN,"CODE.bin","DATA.bin",".",
             "nominal" if rc==0 else label,str(rc)]
        done=subprocess.run(cmd,cwd=dest,env=env,text=True,capture_output=True,timeout=60)
        lines=(done.stdout+"\n"+done.stderr).splitlines()
        need(done.returncode==0 and "W26_ENTRY 0 0 0 0" in lines and "W26_EXIT 0" in lines,
             "No verified pre-call observation/normal exit: "+"\n".join(lines[-14:]))
        obj,=[json.loads(s) for s in lines if s.startswith('{"result":')];need(obj==expected["measurements"],"Debugger and ordinary loader disagree")
        (dest/"row.json").write_text(json.dumps(obj,sort_keys=True)+"\n")
        hashes={k:sha(dest/f) for k,f in FILES.items()};sizes={k:(dest/f).stat().st_size for k,f in FILES.items()}
        need((dest/"CODE-before.bin").read_bytes()==b"\xa5"*n and (dest/"DATA-before.bin").read_bytes()==b"\xa5"*m and
             all(hashes[k]==expected[k] for k in ("input_code","input_data","copied","published_data")),"Different full buffer snapshots")
        cases[label]=dict(**hashes,lengths=sizes,run_id=f"{generation}-loader-{serial:02d}-{label}",measurements=obj)
    return dict(schema=generation+"-loader-v1",fixture="healthy-initialized-cpu-owned",physical=False,production_selected=False,
                raw_data_descriptor_offset=p.cold.image.DESCRIPTOR_OFFSET,device_io="mocked by checked Linux C harness",
                pair=sha(HERE/"PAIR.json"),previous=sha(W25/"PAIR.json"),observer=sha(old.BIN),source=sha(old.SRC),cases=cases)


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--gdb",type=Path);ap.add_argument("--export",type=Path);ap.add_argument("--write",action="store_true");a=ap.parse_args()
    with TemporaryDirectory(dir="/dev/shm") as tmp:r=run(a.export or Path(tmp)/"captures",a.gdb)
    s=json.dumps(r,sort_keys=True,indent=2)+"\n";out=HERE/"LOADER_OBS.json"
    if a.write:out.write_text(s)
    else:need(out.read_text()==s,"Different independent pre/post observations")
    print("Eight fresh debugger-observed harness invocations: zero entry counters, six full byte snapshots per case")
