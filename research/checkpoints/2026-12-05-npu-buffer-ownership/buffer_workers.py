"""Verify the buffer workers using curated inputs, no network and no credentials."""
import argparse
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
from unittest.mock import patch
from elftools.elf.elffile import ELFFile

from buffer_pair import HERE, ROOT, PARENT, CACHE, previous, need, get, raw_proof
import worker_qa as qa

W21=PARENT.with_name("2026-12-05-npu-ingress-workers")
PROOF=(PARENT,W21,PARENT.with_name("2026-11-18-npu-qdma-owner"),PARENT.with_name("2026-09-06-npu-copy"))
RAW=CACHE.parent/"w1700k-rx-audit-source-20"


def box(where,role,out,cmd,env=(),timeout=155):
    need(where==HERE and role.parent==HERE/"workers", "Wrong QA scope")
    inputs={"W22_TX7":(CACHE/"selected/CODE","/images/tx7"), "W22_PARENT":(CACHE/"parent/CODE","/images/parent"),
            "W22_RETAIL":(previous.cold.parent.cold.ORIG/"en7581_MT7996_npu_rv32.bin","/images/retail"),
            "W22_PARENT_ELF":(RAW/"final.elf","/images/parent.elf"), "W22_CHILD":(CACHE/"child/CODE","/images/child"),
            "W22_CHILD_ELF":(CACHE/"buffers.elf","/images/child.elf")}
    private=raw_proof()
    inputs.update(W22_PARENT_DATA=(private/"parent.data","/images/parent.data"),
                  W22_CHILD_RAW_DATA=(private/"child.data","/images/child.data"),
                  W22_SELECTED_MANIFEST=(previous.cold.parent.i["RAW"]/"manifest.json","/images/manifest.json"))
    mapped=[(p,p) for p in (*PROOF,HERE/"INTERFACES.md")]
    mapped.extend([(ROOT/"firmware/npu/gdma.c",ROOT/"firmware/npu/gdma.c"),(ROOT/"firmware/npu/gdma.h",ROOT/"firmware/npu/gdma.h"),
                   (qa.W19,"/shared"),(ROOT/".local/npu-reset/python-lib","/pylib"),
                   (ROOT/".local/npu-barrier/lld/usr/lib/llvm-21/bin","/linker"),(role,"/role"),(role,role)])
    for name in ("PAIR","BOOT","SHARED_POP"):
        p=HERE/(name+".json")
        if p.is_file():mapped.append((p,p))
    mapped.extend(inputs.values())
    libs=("/usr","/bin","/lib","/lib64","/etc/ld.so.cache","/etc/alternatives")
    args=["bwrap","--unshare-all","--die-with-parent","--new-session","--proc","/proc","--dev","/dev","--tmpfs","/tmp",
          *[a for p in libs for a in ("--ro-bind",p,p)], *[a for src,dst in mapped for a in ("--ro-bind",src,dst)],
          "--bind",out,"/out","--chdir",ROOT,"/usr/bin/env","-i","HOME=/tmp","LC_ALL=C","PATH=/linker:/usr/bin:/bin",
          "PYTHONPATH=/role:/pylib","CROSS_COMPILE=riscv64-linux-gnu-","W22_ROOT="+str(ROOT),"W22_REPO="+str(ROOT),
          "W22_REPO_ROOT="+str(ROOT),"W1700K_REPO="+str(ROOT),"W19_REPO_ROOT="+str(ROOT),"W22_REQUIRE_RAW=1",
          "QDMA_REPO="+str(ROOT),"GDMA_SOURCE_ROOT="+str(ROOT),"W20_PROOF_DIR="+str(PARENT),"W22_NEW_PROOF_DIR="+str(HERE),
          *[f"{n}={t}" for n,(s,t) in inputs.items()],*env,*cmd]
    p=subprocess.run(args,text=True,capture_output=True,timeout=timeout)
    if p.returncode:raise ValueError((p.stdout+p.stderr)[-3800:])
    return p.stdout+p.stderr


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("action",choices=("collect","qa"));p.add_argument("waves",type=Path,nargs="*")
    p.add_argument("--only",nargs="+",type=int);p.add_argument("--partial",action="store_true");p.add_argument("--write",action="store_true")
    a=p.parse_args()
    if a.action=="collect":
        need(a.waves,"Missing direct worker receipts")
        with patch.object(qa.collect,"HERE",HERE):r=qa.collect.collect(a.waves,not a.partial)
        if not a.partial:(HERE/"WORKERS.json").write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
        print(len(r["workers"]),"submitted roles;",r["confirmed_responses"],"confirmed OpenAI API responses")
    else:
        ids=set(a.only or range(1,13))
        with patch.object(qa,"box",box):r=qa.checks(HERE,sorted(ids-{7})) if ids-{7} else {}
        if 7 in ids:
            role,=(HERE/"workers").glob("07-*")
            with TemporaryDirectory(dir="/dev/shm") as tmp:
                td=Path(tmp)
                log=box(HERE,role,td,["python3","-B","-m","unittest","discover","-s","/role","-p","test*.py"])
                count=re.search(r"^Ran (\d+) tests? in ",log,re.M);need(count and "skipped=" not in log,"Missing catalog calls")
                box(HERE,role,td,["clang","--target=riscv32","-march=rv32imac","-mabi=ilp32","-std=c11","-Wall","-Wextra","-Werror",
                                   "-Os","-ffreestanding","-fno-builtin","-I/shared","-c","/role/routine.c","-o","/out/unit.o"])
                with (td/"unit.o").open("rb") as fd:
                    e=ELFFile(fd);need(e.elfclass==32 and e["e_machine"]=="EM_RISCV","Wrong catalog architecture")
                    fn={s.name:s["st_size"] for s in e.get_section_by_name(".symtab").iter_symbols() if s["st_info"]["type"]=="STT_FUNC" and s["st_size"]}
                r[role.name]=dict(tests=int(count[1]),skipped=0,hosted=True,hosted_mode="Python drove the compiled shared C reference",
                                  rv32={"routine.c":dict(functions=fn,object_sha256=previous.sha(td/"unit.o"))})
                print(role.name,r[role.name],flush=True)
        need({int(k[:2]) for k in r}==ids,"Missing assigned roles")
        need(not any(entry.get("skipped",0) for entry in r.values()),"Some proposed checks skipped their inputs")
        if not a.only:
            s=json.dumps(r,sort_keys=True,indent=2)+"\n"
            if a.write:(HERE/"QUALIFIED.json").write_text(s)
            else:need((HERE/"QUALIFIED.json").read_bytes()==s.encode(),"Different worker qualification results")
