"""Independently compare the stationary function, linked C, Linux loader and unchanged RX ordering."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from elftools.elf.elffile import ELFFile
import secondary_pair as p
from secondary_pair import HERE,ROOT,W26,BASE,CACHE,need,sha,get,digest
import pool_evidence as prior
import loader_prepost as photos
import return_loader as loader


def reference(export):
    role,=(HERE/"workers").glob("02-*");src=role/"put_reference.S";ld=role/"put_reference.ld";ex=p.views()
    def one(d):
        d.mkdir();(d/"put.ld").write_bytes(ld.read_bytes())
        flags=["clang","--target=riscv32","-march=rv32imac","-mabi=ilp32","-mno-relax"]
        with patch.object(p.prior,"FW",role):
            p.prior.sandbox(d,[*flags,"-c","/buffer/put_reference.S","-o","r.o"])
            p.prior.sandbox(d,[*flags,"-nostdlib","--ld-path=/linker/ld.lld","-Wl,--no-relax,--no-undefined,--build-id=none,-T,/out/put.ld","r.o","-o","r.elf"])
        with (d/"r.elf").open("rb") as f:
            e=ELFFile(f);t,=[s for s in e.iter_sections() if s["sh_flags"]&2 and s["sh_size"]]
            need((e.elfclass,e["e_machine"],e["e_entry"],t["sh_addr"],t["sh_flags"],t["sh_size"])==(32,"EM_RISCV",p.PUBLIC,p.PUBLIC,6,p.POP-p.PUBLIC),"Incorrect native reference")
            return (d/"r.elf").read_bytes(),t.data()
    with TemporaryDirectory(dir="/dev/shm") as t:
        elf,b=one(Path(t)/"a");need((elf,b)==one(Path(t)/"b"),"Nonrepeatable native reference")
    off=p.PUBLIC-BASE;n=p.SITE-p.PUBLIC;child=ex["child"][0][off:off+len(b)]
    need(all(v[0][off:off+len(b)]==b for k,v in ex.items() if k!="child") and child==b[:n]+p.cold.image.jal(p.SITE,p.SELECT,0)+b[n+4:],"Native/child source mismatch")
    if export:
        d=CACHE/"reference.elf";need(not d.exists() or d.read_bytes()==elf,"Different private reference")
        if not d.exists():d.write_bytes(elf)
    i=0;count=0
    while i<len(b):i+=4 if b[i]&3==3 else 2;count+=1
    need(i==len(b),"Unaligned stationary reference")
    return dict(pair=sha(HERE/"PAIR.json"),entry=p.PUBLIC,bytes=len(b),instructions=count,unchanged_outside_word=len(b)-4,
                original=digest(b),child=digest(child),elf=digest(elf),source=sha(src),linker=sha(ld),physical=False)


def linked(bundle):
    rec=get(HERE/"PAIR.json")["build"];rows={}
    for row in get(bundle)["records"]:
        if row["operation"]!="analyze_function" or row["provider"]["id"]!="ghidra" or row["subject"]["identity"]["sha256"]!=rec["elf"]:continue
        z=row["normalized_result"];d=z["procedure"];name=d["name"];s,=[s for s in rec["sections"].values() if s["symbol"]==name]
        need((int(d["address"],16),d["body"]["total_bytes"])==(s["pc"],s["bytes"]),"Bad function extent")
        asm=z["assembly"]
        if name=="w27_hook":need(len(asm)==1 and asm[0].endswith("j 0x84059800"),"Not the selected hook")
        elif name=="w27_select":
            need(len(asm)==7 and asm[2].endswith("jal ra, 0x8405981c") and asm[4].endswith("j 0x84004d5a") and asm[6].endswith("j 0x84004d26"),"Wrong selected or native continuation")
        else:need(name=="w27_put_owned" and sum(": sh " in i for i in asm)==1 and sum("0x18" in i for i in asm)==2 and asm[-1].endswith("ret"),"Incorrect C producer")
        rows[name]=dict(pc=s["pc"],bytes=s["bytes"],assembly=digest("\n".join(asm).encode()),evidence=row["evidence_id"])
    need(len(rows)==3,"Incomplete linked analysis")
    return dict(elf=rec["elf"],pair=sha(HERE/"PAIR.json"),ghidra=rows,physical=False)


def ordering():
    previous=get(W26/"ORDERING.json");w24=get(p.w26.prev.W24/"ORDERING.json");base=w24["entry"];hook=w24["hook"]
    fence=(0x0ff0000f).to_bytes(4,"little");pattern=bytes.fromhex("a247")+fence+bytes.fromhex("1cc0")+fence+p.cold.image.jal(base+12,hook+4,0)
    cohorts={}
    for k,(code,data) in p.views().items():
        need(code[base-BASE:base-BASE+len(pattern)]==pattern and code[hook-BASE:hook-BASE+4]==p.cold.image.jal(hook,base,0),"RX ordering not present in copied CODE")
        if k!="selected":
            for d in (W26,p.w26.W25):
                for s in get(d/"PAIR.json")["build"]["sections"].values():
                    at=s["pc"]-BASE;need(digest(code[at:at+s["bytes"]])==s["sha256"],"Prior selected implementation changed")
        cohorts[k]=dict(code=digest(code),runtime_data=digest(data),fence_body=digest(pattern))
    return dict(pair=sha(HERE/"PAIR.json"),previous=sha(W26/"ORDERING.json"),cohorts=cohorts,**{k:previous[k] for k in ("first_fence","owner_store","second_fence")},physical=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("action",choices=("reference","linked","ordering","production","loader","prepost"))
    ap.add_argument("--bundle",type=Path);ap.add_argument("--write",action="store_true");ap.add_argument("--export",action="store_true");a=ap.parse_args()
    if a.action=="reference":r=reference(a.export)
    elif a.action=="linked":r=linked(a.bundle)
    elif a.action=="ordering":r=ordering()
    elif a.action=="production":
        r=prior.production();need(r==get(W26/"PRODUCTION.json"),"Production comparator changed");r=dict(r,previous=sha(W26/"PRODUCTION.json"))
    else:
        with TemporaryDirectory(dir="/dev/shm") as t:
            if a.action=="loader":
                with patch.multiple(loader,HERE=HERE,W24=W26,CACHE=CACHE):r=loader.replay(CACHE/"loader-review" if a.export else Path(t)/"captures")
            else:
                with patch.multiple(photos,HERE=HERE,W25=W26,CACHE=CACHE):r=photos.run(CACHE/"loader-prepost" if a.export else Path(t)/"captures",generation="w27")
    out=HERE/({"reference":"SOURCE","prepost":"LOADER_OBS"}.get(a.action,a.action.upper())+".json");s=json.dumps(r,sort_keys=True,indent=2)+"\n"
    if a.write:out.write_text(s)
    else:need(out.read_text()==s,"Changed "+a.action)
    print(a.action,"verified")
