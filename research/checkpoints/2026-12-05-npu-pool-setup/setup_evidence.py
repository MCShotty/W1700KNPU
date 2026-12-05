"""Independent stationary reconstruction, linked code, ordering and actual host-loader captures."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from elftools.elf.elffile import ELFFile
import setup_pair as p
from setup_pair import HERE,W27,W26,ROOT,BASE,CACHE,need,get,sha,digest
import secondary_evidence as w27_evidence
import return_loader as loader
import loader_prepost as capture


def sections(file):
    with file.open("rb") as f:
        e=ELFFile(f);need(e.elfclass==32 and e.little_endian and e["e_machine"]=="EM_RISCV","Wrong ELF target")
        return {s.name:(s["sh_addr"],s.data()) for s in e.iter_sections() if s["sh_flags"]&2 and s["sh_size"]}


def source(export):
    role,=(HERE/"workers").glob("02-*");src=role/"leaf_reference.S";ld=role/"leaf_reference.ld"
    def build(d):
        d.mkdir();(d/"ref.ld").write_bytes(ld.read_bytes())
        flags=["clang","--target=riscv32","-march=rv32imac","-mabi=ilp32","-mno-relax"]
        with patch.object(p.prior,"FW",role):
            p.prior.sandbox(d,[*flags,"-c","/buffer/leaf_reference.S","-o","r.o"])
            p.prior.sandbox(d,[*flags,"-nostdlib","--ld-path=/linker/ld.lld","-Wl,--no-relax,--no-undefined,--build-id=none,-T,/out/ref.ld","r.o","-o","r.elf"])
        return (d/"r.elf").read_bytes(),sections(d/"r.elf")
    with TemporaryDirectory(dir="/dev/shm") as t:
        elf,sec=build(Path(t)/"a");need((elf,sec)==build(Path(t)/"b"),"Independent reference not reproducible")
    (_, (lo,body)),=sec.items()
    need(lo==p.LEAF and len(body)==66,"Incorrect standalone public extent")
    sects={k:sections(CACHE/n) for k,n in (("stock","stock-reference.elf"),("parent","parent-reference.elf"),("child","setup.elf"))}
    boot=get(W26/"SOURCE.json")["references"]["boot"]["original"];need(digest(sects["stock"][".setup_builder"][1])==boot,"Independent boot reconstruction changed")
    need(sects["stock"][".setup_leaf"]==(lo,body),"Independent leaf disagrees")
    ims=p.views();rows={}
    for k,side in (("stock","selected"),("parent","parent"),("child","child")):
        rows[k]={}
        for name,(at,n) in p.STATIONARY.items():
            pc,b=sects[k][name];need(pc==at and b==ims[side][0][pc-BASE:pc-BASE+n],"Stationary ELF vs loaded image mismatch")
            i=0;cnt=0
            while i<len(b):i+=4 if b[i]&3==3 else 2;cnt+=1
            need(i==n,"Bad instruction boundary")
            rows[k][name]=dict(bytes=n,instructions=cnt,sha256=digest(b))
    if export:
        d=CACHE/"leaf-reference.elf";need(not d.exists() or d.read_bytes()==elf,"Refusing replacement")
        if not d.exists():d.write_bytes(elf)
    return dict(pair=sha(HERE/"PAIR.json"),stock_builder_reference=sha(W26/"SOURCE.json"),independent_leaf=dict(source=sha(src),linker=sha(ld),elf=digest(elf),body=digest(body)),
                stationary=rows,unchanged_outside_replaced_words=278-24,physical=False)


def linked(path):
    rec=get(HERE/"PAIR.json")["build"];out={}
    for row in get(path)["records"]:
        if row["operation"]!="analyze_function" or row["provider"]["id"]!="ghidra" or row["subject"]["identity"]["sha256"]!=rec["elf"]:continue
        v=row["normalized_result"];d=v["procedure"];name=d["name"];s=rec["symbols"][name];asm=v["assembly"];span=d["body"]["total_bytes"]
        need(int(d["address"],16)==s["pc"],"Different symbol start")
        if name in ("w28_standalone","w28_builder"):
            need(span==(4 if name=="w28_standalone" else 6) and asm[-1].endswith("j "+hex(rec["symbols"]["w28_"+("stand" if name=="w28_standalone" else "boot")+"_route"]["pc"])),"Ghidra public entry did not stop at the dispatch")
        else:
            need(span==s["bytes"],"Unverified linked function extent")
            if name.endswith("_route"):
                key=name[4:-6];_,join,func=p.PATHS[key]
                need(sum(": jal ra, "+hex(rec["symbols"]["w28_"+func]["pc"]) in i for i in asm)==1 and asm[-1].endswith("j "+hex(join)),"Incorrect C call or rejoin")
            else:
                count=sum(any(": "+op+" " in i for op in ("sw","c.sw","sh","c.sh")) for i in asm)
                need(asm[-1].endswith("ret") and count=={"w28_descriptors":8,"w28_pointer":1,"w28_clear_small":2,"w28_finish":3}[name],"Wrong store count")
        out[name]=dict(pc=s["pc"],elf_bytes=s["bytes"],analyzed_bytes=span,assembly=digest("\n".join(asm).encode()),evidence=row["evidence_id"])
    need(set(out)==set(rec["symbols"]),"Missing Ghidra evidence")
    return dict(pair=sha(HERE/"PAIR.json"),elf=rec["elf"],symbols=out,physical=False)


def ordering():
    w24=get(p.w26.prev.W24/"ORDERING.json");base=w24["entry"];hook=w24["hook"];fence=(0x0ff0000f).to_bytes(4,"little")
    pattern=bytes.fromhex("a247")+fence+bytes.fromhex("1cc0")+fence+p.cold.image.jal(base+12,hook+4,0)
    rows={};reserved=p.prior.reservations(get(p.cold.parent.i["RAW"]/"manifest.json"),0x84059c00,0x800)
    need(any(z.get("component")=="packets" for z in reserved),"Expected nonempty earlier reservation")
    for k,(code,data) in p.views().items():
        need(code[base-BASE:base-BASE+len(pattern)]==pattern and code[hook-BASE:hook-BASE+4]==p.cold.image.jal(hook,base,0),"Missing selected RX ordering")
        if k!="selected":
            for d in (W27,W26,p.w26.W25):
                for s in get(d/"PAIR.json")["build"]["sections"].values():
                    i=s["pc"]-BASE;need(digest(code[i:i+s["bytes"]])==s["sha256"],"Previously integrated callable changed")
        for z in reserved:
            if z.get("component")=="packets":need(digest(code[z["start"]-BASE:z["end"]-BASE])==z["sha256"],"Existing packet component changed")
        rows[k]=dict(code=digest(code),runtime_data=digest(data),fence_body=digest(pattern))
    old=get(W27/"ORDERING.json")
    return dict(pair=sha(HERE/"PAIR.json"),previous=sha(W27/"ORDERING.json"),cohorts=rows,protected_reserved_component="packets",
                **{k:old[k] for k in ("first_fence","owner_store","second_fence")},physical=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("kind",choices=("source","linked","ordering","production","loader","prepost"))
    ap.add_argument("--bundle",type=Path);ap.add_argument("--write",action="store_true");ap.add_argument("--export",action="store_true");a=ap.parse_args()
    if a.kind=="source":r=source(a.export)
    elif a.kind=="linked":r=linked(a.bundle)
    elif a.kind=="ordering":r=ordering()
    elif a.kind=="production":
        r=w27_evidence.prior.production();prev=get(W27/"PRODUCTION.json")
        need({k:v for k,v in r.items() if k!="previous"}=={k:v for k,v in prev.items() if k!="previous"},"Production comparison changed")
        r=dict(r,previous=sha(W27/"PRODUCTION.json"))
    else:
        with TemporaryDirectory(dir="/dev/shm") as t:
            if a.kind=="loader":
                with patch.multiple(loader,HERE=HERE,W24=W27,CACHE=CACHE):r=loader.replay(CACHE/"loader-review" if a.export else Path(t)/"capture")
            else:
                with patch.multiple(capture,HERE=HERE,W25=W27,CACHE=CACHE):r=capture.run(CACHE/"loader-prepost" if a.export else Path(t)/"capture",generation="w28")
    out=HERE/(("LOADER_OBS" if a.kind=="prepost" else a.kind.upper())+".json");s=json.dumps(r,sort_keys=True,indent=2)+"\n"
    if a.write:out.write_text(s)
    else:need(out.read_text()==s,"Different "+a.kind+" evidence")
    print(a.kind,"verified")
