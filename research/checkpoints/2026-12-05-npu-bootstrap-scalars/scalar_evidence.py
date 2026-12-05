"""Independent static source comparisons, Ghidra extents, loader captures and retained RX ordering."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import scalar_pair as p
from scalar_pair import HERE,W29,ROOT,CACHE,BASE,need,sha,digest,get
import delivery_evidence as prev
import pci_prefix as pci
import provider_run as provider
from scalar_trace import EXTENTS

def source(export):
    role,=(HERE/"workers").glob("02-*");src=role/"reference.S";ld=role/"reference.ld"
    def build(td):
        td.mkdir();flags=["clang","--target=riscv32","-march=rv32imac","-mabi=ilp32","-mno-relax"]
        with patch.object(p.prior,"FW",role):
            p.prior.sandbox(td,[*flags,"-c","/buffer/reference.S","-o","r.o"])
            p.prior.sandbox(td,[*flags,"-nostdlib","--ld-path=/linker/ld.lld","-Wl,--no-relax,--no-undefined,--build-id=none,-T,/buffer/reference.ld","r.o","-o","r.elf"])
        f=td/"r.elf";return f.read_bytes(),{pc:b for pc,b in prev.old.sections(f).values()}
    with TemporaryDirectory(dir="/dev/shm") as tmp:
        raw,sections=build(Path(tmp)/"a");need((raw,sections)==build(Path(tmp)/"b"),"Independent assembly changed")
    ims=p.views();orig=prev.old.sections(CACHE/"stock.elf");child=prev.old.sections(CACHE/"scalars.elf");out={}
    need(set(sections)=={v[0] for v in p.PUBLIC.values()},"Different independent section set")
    for k,(pc,n) in p.PUBLIC.items():
        i=pc-BASE;body=sections[pc];new=child[".sc_"+k][1];need(len(body)==n and (pc,body)==orig[".sc_"+k] and ims["parent"][0][i:i+n]==ims["selected"][0][i:i+n]==body and ims["child"][0][i:i+n]==new,"Original reconstruction differs")
        allowed={at-pc+j for at,*_ in p.SITES.values() if pc<=at<pc+n for j in range(4)}
        diff=[j for j,(x,y) in enumerate(zip(body,new,strict=True)) if x!=y];need(set(diff)<=allowed and digest(body)==p.NATIVE[k],"Extra in-place difference")
        out[k]=dict(pc=pc,bytes=n,original=digest(body),candidate=digest(new),replacement_bytes=len(allowed),different_bytes=len(diff))
    if export:
        f=CACHE/"independent.elf";need(not f.exists() or f.read_bytes()==raw,"Different reference export")
        if not f.exists():f.write_bytes(raw)
    return dict(pair=sha(HERE/"PAIR.json"),source=sha(src),linker=sha(ld),independent_elf=digest(raw),reference_elf=sha(CACHE/"stock.elf"),candidate_elf=sha(CACHE/"scalars.elf"),setters=out,physical=False)

def linked(bundle):
    b=get(HERE/"PAIR.json")["build"];symbols={}
    for r in get(bundle)["records"]:
        if r["operation"]!="analyze_function" or r["provider"]["id"]!="ghidra" or r["subject"]["identity"]["sha256"]!=b["elf"]:continue
        v=r["normalized_result"];pp=v["procedure"];name=pp["name"];s=b["symbols"][name];n=pp["body"]["total_bytes"];asm=v["assembly"]
        need(int(pp["address"],16)==s["pc"] and n=={"w30_band0":6,"w30_force":10}.get(name,s["bytes"]),"Unexpected reachable extent")
        if name in ("w30_band0","w30_force"):
            rt="band" if name=="w30_band0" else "store";need(asm[-1].endswith("j "+hex(b["symbols"]["w30_"+rt+"_route"]["pc"])),"Different native entry transfer")
        elif name.endswith("_route"):
            k=name[4:-6];pc,leaf,_=p.SITES[k];need(asm[-1].endswith("j "+hex(pc+4)) and sum(": jal ra, "+hex(b["symbols"]["w30_"+leaf]["pc"]) in i for i in asm)==1,"Wrong C target/rejoin")
        else:need(asm[-1].endswith("ret"),"No compiled scalar return")
        symbols[name]=dict(pc=s["pc"],elf_bytes=s["bytes"],analyzed_bytes=n,assembly=digest("\n".join(asm).encode()),evidence=r["evidence_id"])
    need(set(symbols)==set(b["symbols"]),"Missing linked functions")
    return dict(pair=sha(HERE/"PAIR.json"),elf=b["elf"],symbols=symbols,physical=False)

def ordering():
    old=get(W29/"ORDERING.json");pc,hook=old["entry"],old["hook"];fence=bytes.fromhex("0f00f00f")
    body=bytes.fromhex("a247")+fence+bytes.fromhex("1cc0")+fence+p.cold.image.jal(pc+12,hook+4,0)
    earlier=(p.prev.prev.w26.W25,p.prev.prev.W26,p.prev.prev.W27,p.prev.W28,W29);out={}
    for side,(code,data) in p.views().items():
        def at(a,n):return code[a-BASE:a-BASE+n]
        need(at(pc,16)==body and at(hook,4)==p.cold.image.jal(hook,pc,0),"Lost RX ordering")
        kept={}
        if side!="selected":
            for d in earlier:
                rec=get(d/"PAIR.json")["build"]["sections"];kept[d.name]={}
                for k,s in rec.items():
                    h=digest(at(s["pc"],s["bytes"]));need(h==s["sha256"],"Earlier code changed");kept[d.name][k]=h
        out[side]=dict(code=digest(code),runtime_data=digest(data),ordered_body=digest(body),ordered_slice=digest(body[2:12]),prior_sections=kept)
    return dict(**{k:old[k] for k in ("entry","hook","body_bytes","slice_bytes","first_fence","owner_store","second_fence","physical")},cohorts=out,pair=sha(HERE/"PAIR.json"),previous=sha(W29/"ORDERING.json"))

def host_artifacts(export):
    cp,_=provider.backend();mods=cp.modules(True);need(all(sha(f)==v for f,v,_,_ in mods),"Different original module")
    with TemporaryDirectory(dir="/dev/shm") as t:
        elfs,hooks,found=cp.c._dma.make(Path(t),mods);funcs,_=pci.symbols(elfs,mods)
        out={f.name:sha(f) for f in elfs}
        if export:
            folder=CACHE/"host-elf";folder.mkdir(mode=0o700,exist_ok=True)
            for f in elfs:
                d=folder/f.name;need(not d.exists() or sha(d)==sha(f),"Different retained host ELF")
                if not d.exists():d.write_bytes(f.read_bytes())
    need(all(k in found and k not in hooks for k in ("mt76_npu_init","airoha_npu_get","mt76_alloc_device")),"Not a native cross-module binding")
    return dict(pair=sha(HERE/"PAIR.json"),source_lock=sha(ROOT/"firmware/source-lock.json"),modules={f.name:v for f,v,*_ in mods},elf=out,functions=funcs,physical=False)

def resources():
    eff=get(HERE/"EFFECTS.json")["cohorts"];prior_wire=get(W29/"WIRE.json")["cohorts"]["child"];ims=p.views();out={}
    for name,n in EXTENTS.items():
        op,_,_,width,_,at=p.prev.SPEC[name];i=at-BASE;need(width==4,"Incorrect original resource width")
        originals=[digest(code[i:i+n]) for code,data in ims.values()];need(len(set(originals))==1,"Changed opaque native function")
        x,=eff["parent"]["resources"][name];y,=eff["child"]["resources"][name]
        need(x==y and at<=x["pc"]<=at+n-4 and x["width"]==4 and x["in_implementation"] and
             x["input"]==prior_wire[name]["value_digest"] and (x["stored"]==x["input"])==(name!="txcheck"),"Different nominal software publication")
        if name=="txcheck":need(x["stored"]==get(W29/"WAIT.json")["cohorts"]["child"]["resident_value"],"Lost prior guest resident-store evidence")
        out[name]=dict(operation=op,entry=at,bytes=n,body=originals[0],store_pc=x["pc"],incoming=x["input"],stored=x["stored"],same_word=x["input"]==x["stored"])
    return dict(pair=sha(HERE/"PAIR.json"),effects=sha(HERE/"EFFECTS.json"),previous_wire=sha(W29/"WIRE.json"),previous_wait=sha(W29/"WAIT.json"),
                native=out,cohorts=["selected","parent","child"],exercised=["parent","child"],physical_backing_known=False,physical=False)

if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("kind",choices=("source","linked","ordering","production","host","resources","loader","prepost"));ap.add_argument("--bundle",type=Path);ap.add_argument("--export",action="store_true");ap.add_argument("--write",action="store_true");a=ap.parse_args()
    if a.kind=="source":r=source(a.export)
    elif a.kind=="linked":r=linked(a.bundle)
    elif a.kind=="host":r=host_artifacts(a.export)
    elif a.kind=="resources":r=resources()
    elif a.kind=="ordering":r=ordering()
    elif a.kind=="production":
        old=prev.production();need(old==get(W29/"PRODUCTION.json"),"Changing shipping comparison");r=dict(old,previous=sha(W29/"PRODUCTION.json"))
    else:
        with TemporaryDirectory(dir="/dev/shm") as t:
            if a.kind=="loader":
                with patch.multiple(prev.old.loader,HERE=HERE,W24=W29,CACHE=CACHE):r=prev.old.loader.replay(CACHE/"loader-review" if a.export else Path(t)/"capture")
            else:
                with patch.multiple(prev.old.capture,HERE=HERE,W25=W29,CACHE=CACHE):r=prev.old.capture.run(CACHE/"loader-prepost" if a.export else Path(t)/"capture",generation="w30")
    f=HERE/(("LOADER_OBS" if a.kind=="prepost" else a.kind.upper())+".json");s=json.dumps(r,sort_keys=True,indent=2)+"\n"
    if a.write:f.write_text(s)
    else:need(f.read_text()==s,"Different "+a.kind)
    print(a.kind,"verified",flush=True)
