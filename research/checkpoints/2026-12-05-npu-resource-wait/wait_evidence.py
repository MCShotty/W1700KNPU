"""Independently verify Ghidra records, true source fragments, earlier ownership and the checked loader."""
import argparse
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from unittest.mock import patch
import wait_pair as p
from wait_pair import HERE,W30,W29,W28,ROOT,CACHE,BASE,need,get,sha,digest
import scalar_evidence as prev
from consumers import CELLS

def source(export):
    role,=(HERE/"workers").glob("02-*");src=role/"reference.S";ld=role/"reference.ld"
    def build(td):
        td.mkdir();flags=["clang","--target=riscv32","-march=rv32imac","-mabi=ilp32","-mno-relax"]
        with patch.object(p.prior,"FW",role):
            p.prior.sandbox(td,[*flags,"-c","/buffer/reference.S","-o","r.o"])
            p.prior.sandbox(td,[*flags,"-nostdlib","--ld-path=/linker/ld.lld","-Wl,--no-relax,--no-undefined,--build-id=none,-T,/buffer/reference.ld","r.o","-o","r.elf"])
        f=td/"r.elf";return f.read_bytes(),{pc:b for pc,b in prev.prev.old.sections(f).values()}
    with TemporaryDirectory(dir="/dev/shm") as t:
        raw,rs=build(Path(t)/"a");need((raw,rs)==build(Path(t)/"b"),"Independent reference differs on rebuild")
    ims=p.views();stock=prev.prev.old.sections(CACHE/"stock.elf");new=prev.prev.old.sections(CACHE/"wait.elf");rows={}
    for k,(pc,text) in p.SITES.items():
        i=pc-BASE;v=bytes.fromhex(text);need(rs[pc]==v and stock[".rw_"+k]==(pc,v) and ims["parent"][0][i:i+4]==ims["selected"][0][i:i+4]==v,"Independent native fragment differs")
        want=p.cold.image.jal(pc,p.START,0);need(new[".rw_"+k]==(pc,want) and ims["child"][0][i:i+4]==want,"Different shared hook")
        rows[k]=dict(pc=pc,bytes=4,original=digest(v),candidate=digest(want),zero=p.WAIT,nonzero=p.SPAN)
    need(set(rs)=={p.FIRST,p.RETRY},"Unexpected standalone reference")
    for code,_ in ims.values():need(code[p.RETRY-4-BASE:p.RETRY-BASE]==p.cold.image.jal(p.RETRY-4,p.DELAY,1),"Delay call/link changed")
    if export:
        f=CACHE/"independent.elf";need(not f.exists() or f.read_bytes()==raw,"Different existing comparison ELF")
        if not f.exists():f.write_bytes(raw)
    return dict(pair=sha(HERE/"PAIR.json"),source=sha(src),linker=sha(ld),independent_elf=digest(raw),reference_elf=sha(CACHE/"stock.elf"),candidate_elf=sha(CACHE/"wait.elf"),
                fragments=rows,delay=dict(pc=p.RETRY-4,target=p.DELAY,link=p.RETRY,argument=100),superseded=p.overlap(ims["parent"][0],ims["child"][0]),physical=False)

def linked(bundle):
    b=get(HERE/"PAIR.json")["build"];out={}
    for r in get(bundle)["records"]:
        if r["operation"]!="analyze_function" or r["provider"]["id"]!="ghidra" or r["subject"]["identity"]["sha256"]!=b["elf"]:continue
        v=r["normalized_result"];proc=v["procedure"];k=proc["name"];s=b["symbols"][k];asm=v["assembly"];n=proc["body"]["total_bytes"]
        need(k not in out and int(proc["address"],16)==s["pc"] and n==s["bytes"],"Different linked range")
        if k in ("w31_first","w31_retry"):need(len(asm)==1 and asm[0].endswith("j "+hex(p.START)),"Different public decision")
        elif k=="w31_wait_route":
            need(asm[-3].endswith("beq a5, zero, "+hex(p.START+40)) and asm[-2].endswith("j "+hex(p.SPAN)) and asm[-1].endswith("j "+hex(p.WAIT)) and
                 sum(": jal ra, "+hex(p.START+44) in s for s in asm)==1,"Different compiled truth table")
        else:need(len(asm)==3 and ": lw " in asm[1] and asm[2].endswith("ret"),"Not a single resident declaration load")
        out[k]=dict(pc=s["pc"],elf_bytes=n,analyzed_bytes=n,assembly=digest("\n".join(asm).encode()),evidence=r["evidence_id"])
    need(set(out)==set(b["symbols"]),"Incomplete Ghidra receipt");return dict(pair=sha(HERE/"PAIR.json"),elf=b["elf"],symbols=out,physical=False)

def ordering():
    old=get(W30/"ORDERING.json");pc,hook=old["entry"],old["hook"];fence=bytes.fromhex("0f00f00f")
    body=bytes.fromhex("a247")+fence+bytes.fromhex("1cc0")+fence+p.cold.image.jal(pc+12,hook+4,0)
    v=p.prev.prev.prev;earlier=(v.w26.W25,v.W26,v.W27,W28,W29,W30);ims=p.views();over=p.overlap(ims["parent"][0],ims["child"][0]);out={}
    for side,(code,data) in ims.items():
        def at(a,n):return code[a-BASE:a-BASE+n]
        need(at(pc,16)==body and at(hook,4)==p.cold.image.jal(hook,pc,0),"Different selected RX ordering")
        kept={}
        if side!="selected":
            for d in earlier:
                s=get(d/"PAIR.json")["build"]["sections"];kept[d.name]={}
                for k,r in s.items():
                    h=digest(at(r["pc"],r["bytes"]));expect=r["sha256"]
                    if d==W28 and k==".setup_builder" and side=="child":
                        need(expect==over["before"],"Unbound W28 owner");expect=over["after"]
                    need(h==expect,"Changed inherited code: "+k);kept[d.name][k]=h
        out[side]=dict(code=digest(code),runtime_data=digest(data),ordered_body=digest(body),ordered_slice=digest(body[2:12]),prior_sections=kept)
    return dict(**{k:old[k] for k in ("entry","hook","body_bytes","slice_bytes","first_fence","owner_store","second_fence","physical")},cohorts=out,
                superseded=over,pair=sha(HERE/"PAIR.json"),previous=sha(W30/"ORDERING.json"))

def sx(v,n):return (v^(1<<(n-1)))-(1<<(n-1))
def direct(code,pcs,field):
    hits=[]
    def load(pc):
        i=pc-BASE;w=int.from_bytes(code[i:i+4],"little");return w,4 if w&3==3 else 2
    for pc in pcs:
        w,n=load(pc)
        if n!=4 or w&127!=0x17:continue
        reg=(w>>7)&31;base=(pc+(w&0xfffff000))&0xffffffff;j=pc+4
        if j not in pcs:continue
        w,n=load(j)
        if n==4 and w&0x707f==0x13 and (w>>15)&31==reg:
            base=(base+sx(w>>20,12))&0xffffffff;reg=(w>>7)&31;j+=4
            if j not in pcs:continue
            w,n=load(j)
        tag=None
        if n==4 and (w>>15)&31==reg and w&0x707f in (0x2003,0x2023):
            tag="read" if w&127==3 else "write";off=sx(w>>20 if tag=="read" else ((w>>25)<<5)|((w>>7)&31),12)
        elif n==2 and (w&0xe003) in (0x4000,0xc000) and 8+((w>>7)&7)==reg:
            tag="read" if w&0xe000==0x4000 else "write";off=((w>>10)&7)*8+((w>>6)&1)*4+((w>>5)&1)*64
        if tag and (base+off)&0xffffffff==field:hits.append(dict(root=pc,pc=j,access=tag))
    return hits

def inventory():
    pth=ROOT/"research/checkpoints/2026-09-05-npu-reset/ghidra-current-rv32-concurrent-final/en7581_MT7996_npu_rv32.bin.txt"
    need(sha(pth)=="08b3cf7e1da9a7e2ce39a184bedb74e271397be4425707070764de5f86059a5e","Historical listing identity changed")
    blocks=re.findall(r"^FUNCTION [^\n]+.*?(?=^FUNCTION |\Z)",pth.read_text().replace("\r\n","\n"),re.M|re.S)
    ims=p.views();out={};seen=set()
    for key,cell in CELLS.items():
        out[key]=[]
        for text in blocks:
            decomp,sep,assembly=text.partition("ASSEMBLY")
            if "DAT_ram_"+format(cell,"08x") not in decomp:continue
            need(bool(sep),"Missing donor assembly");pcs=set(int(v,16) for v in re.findall(r"^ram:([0-9a-f]+) ",assembly,re.M));pc=min(pcs);last=max(pcs);seen.add(pc)
            size=4 if int.from_bytes(ims["selected"][0][last-BASE:last-BASE+2],"little")&3==3 else 2
            row=dict(pc=pc,end=last+size,listing=digest(assembly.strip().encode()),statically_referenced=True)
            for side in ("selected","parent","child"):
                row[side]=direct(ims[side][0],pcs,cell)
            out[key].append(row)
        need(out[key],"No named historical references")
    return dict(listing=sha(pth),pair=sha(HERE/"PAIR.json"),references=out,reference_counts={k:len(v) for k,v in out.items()},unique_procedures=len(seen),
                classification="Original named decompiler references; selected adjacent AUIPC/addi/load-or-store matches are lower bounds, not execution.",physical=False)

if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("kind",choices=("source","linked","ordering","inventory","production","loader","prepost"));ap.add_argument("--bundle",type=Path);ap.add_argument("--export",action="store_true");ap.add_argument("--write",action="store_true");a=ap.parse_args()
    if a.kind=="source":r=source(a.export)
    elif a.kind=="linked":r=linked(a.bundle)
    elif a.kind=="ordering":r=ordering()
    elif a.kind=="inventory":r=inventory()
    elif a.kind=="production":
        x=prev.prev.production();need(x==get(W29/"PRODUCTION.json"),"Prior shipping comparison changed")
        latest=get(W30/"PRODUCTION.json");need({k:v for k,v in x.items() if k!="previous"}=={k:v for k,v in latest.items() if k!="previous"},"Different W30 shipping baseline")
        r=dict(x,previous=sha(W30/"PRODUCTION.json"))
    else:
        loader=prev.prev.old
        with TemporaryDirectory(dir="/dev/shm") as t:
            if a.kind=="loader":
                with patch.multiple(loader.loader,HERE=HERE,W24=W30,CACHE=CACHE):r=loader.loader.replay(CACHE/"loader-review" if a.export else Path(t)/"capture")
            else:
                with patch.multiple(loader.capture,HERE=HERE,W25=W30,CACHE=CACHE):r=loader.capture.run(CACHE/"loader-prepost" if a.export else Path(t)/"capture",generation="w31")
    f=HERE/(("LOADER_OBS" if a.kind=="prepost" else a.kind.upper())+".json");s=json.dumps(r,sort_keys=True,indent=2)+"\n"
    if a.write:f.write_text(s)
    else:need(f.read_text()==s,"Different "+a.kind)
    print(a.kind,"verified",flush=True)
