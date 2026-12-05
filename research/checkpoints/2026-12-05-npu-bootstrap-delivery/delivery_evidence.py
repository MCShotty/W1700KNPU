"""Verify the selected loader, inheritance, fixed wrapper sources and compiled symbol extents."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import delivery_pair as p
from delivery_pair import HERE, W28, CACHE, BASE, get, sha, digest, need
import setup_evidence as old

def capture(kind, export):
    with TemporaryDirectory(dir="/dev/shm") as td:
        if kind == "loader":
            with patch.multiple(old.loader,HERE=HERE,W24=W28,CACHE=CACHE):
                return old.loader.replay(CACHE/"loader-review" if export else Path(td)/"capture")
        with patch.multiple(old.capture,HERE=HERE,W25=W28,CACHE=CACHE):
            return old.capture.run(CACHE/"loader-prepost" if export else Path(td)/"capture",generation="w29")

def ordering():
    w24=p.prev.w26.prev.W24; prior=get(W28/"ORDERING.json"); rec=get(w24/"ORDERING.json")
    pc=rec["entry"]; hook=rec["hook"]; fence=bytes.fromhex("0f00f00f")
    sequence=bytes.fromhex("a247")+fence+bytes.fromhex("1cc0")+fence+p.cold.image.jal(pc+12,hook+4,0)
    sites={k:prior[k] for k in ("first_fence","owner_store","second_fence")}
    need(list(sites.values())==[pc+2,pc+6,pc+8],"Wrong ordering sites")
    earlier=(p.prev.w26.W25,p.prev.W26,p.prev.W27,W28);out={}
    for side,(code,data) in p.views().items():
        def at(addr,n):return code[addr-BASE:addr-BASE+n]
        need(at(pc,16)==sequence and at(hook,4)==p.cold.image.jal(hook,pc,0),"RX ordering body or hook changed")
        kept={}
        if side!="selected":
            for checkpoint in earlier:
                items=get(checkpoint/"PAIR.json")["build"]["sections"]
                kept[checkpoint.name]={}
                for name,s in items.items():
                    fp=digest(at(s["pc"],s["bytes"]));need(fp==s["sha256"],"Earlier source island changed")
                    kept[checkpoint.name][name]=fp
        out[side]=dict(code=digest(code),runtime_data=digest(data),ordered_body=digest(sequence),ordered_slice=digest(sequence[2:12]),prior_sections=kept)
    return dict(pair=sha(HERE/"PAIR.json"),previous=sha(W28/"ORDERING.json"),cohorts=out,entry=pc,hook=hook,body_bytes=16,slice_bytes=10,**sites,physical=False)

def source(export):
    role,=(HERE/"workers").glob("02-*"); src=role/"reference.S";ld=role/"reference.ld"
    def build(d):
        d.mkdir();flags=["clang","--target=riscv32","-march=rv32imac","-mabi=ilp32","-mno-relax"]
        with patch.object(p.prior,"FW",role):
            p.prior.sandbox(d,[*flags,"-c","/buffer/reference.S","-o","r.o"])
            p.prior.sandbox(d,[*flags,"-nostdlib","--ld-path=/linker/ld.lld","-Wl,--no-relax,--no-undefined,--build-id=none,-T,/buffer/reference.ld","r.o","-o","r.elf"])
        f=d/"r.elf";return f.read_bytes(),{pc:b for pc,b in old.sections(f).values()}
    with TemporaryDirectory(dir="/dev/shm") as t:
        raw,s=build(Path(t)/"one");need((raw,s)==build(Path(t)/"two"),"Independent source changed on repeat build")
    ims=p.views();stock=old.sections(CACHE/"stock.elf");cand=old.sections(CACHE/"callbacks.elf");out={}
    for k,(_,pc,n,_,call,_) in p.SPEC.items():
        b=s[pc];v=cand[".cb_"+k][1];i=pc-BASE
        need(len(b)==len(v)==n and stock[".cb_"+k]==(pc,b) and ims["parent"][0][i:i+n]==ims["selected"][0][i:i+n]==b and ims["child"][0][i:i+n]==v,"Independent complete wrapper disagrees: "+k)
        j=call-pc-2 if k=="txcheck" else 0; m=6 if k=="txcheck" else 4
        need(v[:j]==b[:j] and v[j+m:]==b[j+m:] and v[j:j+m]!=b[j:j+m],"Change outside designated wrapper span")
        out[k]=dict(pc=pc,bytes=n,original=digest(b),candidate=digest(v),replacement_bytes=m,different_bytes=sum(x!=y for x,y in zip(b,v,strict=True)))
    need(set(s)=={x[1] for x in p.SPEC.values()},"Unexpected independent section")
    if export:
        dest=CACHE/"independent.elf";need(not dest.exists() or dest.read_bytes()==raw,"Different private source reference")
        if not dest.exists():dest.write_bytes(raw)
    return dict(pair=sha(HERE/"PAIR.json"),source=sha(src),linker=sha(ld),independent_elf=digest(raw),reference_elf=sha(CACHE/"stock.elf"),candidate_elf=sha(CACHE/"callbacks.elf"),wrappers=out,physical=False)

def linked(bundle):
    b=get(HERE/"PAIR.json")["build"];out={}
    for r in get(bundle)["records"]:
        if r["operation"]!="analyze_function" or r["provider"]["id"]!="ghidra" or r["subject"]["identity"]["sha256"]!=b["elf"]:continue
        v=r["normalized_result"];proc=v["procedure"];name=proc["name"];sym=b["symbols"][name];a=v["assembly"];n=proc["body"]["total_bytes"]
        if name in {"w29_"+k for k in p.SPEC if k!="txcheck"}:
            expected=4;dest=b["symbols"][name+"_route"]["pc"];need(a[-1].endswith("j "+hex(dest)),"Public jump not corroborated")
        else:expected=sym["bytes"]
        need(name not in out and int(proc["address"],16)==sym["pc"] and n==expected,"Wrong linked analysis extent")
        out[name]=dict(pc=sym["pc"],elf_bytes=sym["bytes"],analyzed_bytes=n,assembly=digest("\n".join(a).encode()),evidence=r["evidence_id"])
    need(set(out)==set(b["symbols"]),"Incomplete Ghidra coverage")
    return dict(pair=sha(HERE/"PAIR.json"),elf=b["elf"],symbols=out,physical=False)

def production():
    r=old.w27_evidence.prior.production();pr=get(W28/"PRODUCTION.json")
    need({k:v for k,v in r.items() if k!="previous"}=={k:v for k,v in pr.items() if k!="previous"},"Shipping comparison changed")
    return dict(r,previous=sha(W28/"PRODUCTION.json"))

if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("kind",choices=("source","linked","ordering","production","loader","prepost"));ap.add_argument("--bundle",type=Path);ap.add_argument("--export",action="store_true");ap.add_argument("--write",action="store_true");a=ap.parse_args()
    if a.kind in ("loader","prepost"):r=capture(a.kind,a.export)
    elif a.kind=="source":r=source(a.export)
    elif a.kind=="linked":r=linked(a.bundle)
    elif a.kind=="production":r=production()
    else:r=ordering()
    out=HERE/(("LOADER_OBS" if a.kind=="prepost" else a.kind.upper())+".json");s=json.dumps(r,sort_keys=True,indent=2)+"\n"
    if a.write:out.write_text(s)
    else:need(out.read_text()==s,"Different "+a.kind+" evidence")
    print(a.kind,"verified")
