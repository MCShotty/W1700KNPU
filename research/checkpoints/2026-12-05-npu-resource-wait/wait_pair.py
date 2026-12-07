"""Build the source-owned resident-word decisions as a scoped successor of the checked W30 pair."""
import argparse
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent;W30=HERE.with_name("2026-12-05-npu-bootstrap-scalars");sys.path.insert(0,str(W30))
import scalar_pair as prev
from scalar_pair import ROOT,BASE,cold,prior,need,sha,get,digest
W29=prev.W29;W28=prev.prev.W28
FW=ROOT/"firmware/npu/resource-wait";CACHE=prev.CACHE.with_name("w1700k-resource-wait-31")
PARENT="6104a1fd77b253980a0f69b3ebd1cf4bff7dd159bed9c5f4d88ad906bbfa9e0d"
FIRST,RETRY,WAIT,SPAN=0x84004f0a,0x84004f16,0x84004f0e,0x84004f1a
DELAY=0x8400420a;START=0x8405d000;END=0x8405d800;FIELD=0x3e90469c
SITES={"first":(FIRST,"1c4099e7"),"retry":(RETRY,"1c40fddb")}
SECTIONS=(".rw_first",".rw_retry",".rw_route",".rw_text")
def link(td,original):
    td.mkdir();flags=["clang","--target=riscv32","-march=rv32imac","-mabi=ilp32","-Os","-ffreestanding","-Wextra","-Wall","-Werror",
                      "-fno-builtin","-fno-stack-protector","-fno-pic","-mno-relax","-msmall-data-limit=0"]
    files=["decisions.S"] if original else ["decisions.S","route.S","resident.c"]
    with patch.object(prior,"FW",FW):
        for f in files:prior.sandbox(td,[*flags,*(["-DW31_REFERENCE"] if original else []),"-c","/buffer/"+f,"-o",f+".o"])
        prior.sandbox(td,[*flags,"-nostdlib","--ld-path=/linker/ld.lld","-Wl,--no-relax,--no-undefined,--build-id=none,-z,max-page-size=4096,-T,/buffer/wait.ld",*[f+".o" for f in files],"-o","wait.elf"])
    f=td/"wait.elf"
    with f.open("rb") as fp:
        e=ELFFile(fp);need((e.elfclass,e.little_endian,e["e_machine"],e["e_entry"])==(32,True,"EM_RISCV",FIRST),"Wrong reader ELF")
        sections={s.name:(s["sh_addr"],s.data()) for s in e.iter_sections() if s["sh_flags"]&2 and s["sh_size"]}
        need(set(sections)==set(SECTIONS[:2] if original else SECTIONS) and all(s["sh_flags"]==6 for s in e.iter_sections() if s.name in sections),"Different allocated sections")
        symbols={v.name:dict(pc=v["st_value"],bytes=v["st_size"]) for v in e.get_section_by_name(".symtab").iter_symbols() if v["st_info"]["type"]=="STT_FUNC" and v["st_size"]}
        need(set(symbols)==({"w31_first","w31_retry"} if original else {"w31_first","w31_retry","w31_wait_route","w31_read_resident"}),"Unexpected function set")
    return sections,symbols,sha(f)

def overlap(parent,child):
    gen=get(W28/"PAIR.json")["build"]["sections"][".setup_builder"];lo,n=gen["pc"],gen["bytes"];i=lo-BASE
    a,b=parent[i:i+n],child[i:i+n];need(n==212 and digest(a)==gen["sha256"],"Wrong prior W28 section owner")
    offsets={pc-lo+j for pc,_ in SITES.values() for j in range(4)};need(len(offsets)==8 and all(0<=j<n for j in offsets),"Replacement not in recorded owner")
    need(all(x==y for j,(x,y) in enumerate(zip(a,b,strict=True)) if j not in offsets),"Changed other bytes of W28 builder")
    return dict(generation=W28.name,section=".setup_builder",pc=lo,bytes=n,before=digest(a),after=digest(b),unchanged_outside=n-len(offsets),sites=[FIRST,RETRY],changed=sum(x!=y for x,y in zip(a,b,strict=True)))

def validate(parent,child,ref,sec,sy,manifest):
    raw,old=parent;code,data=child;jal=cold.image.jal
    need(digest(raw)==PARENT and len(raw)==len(code) and len(old)==len(data),"Wrong direct parent or geometry")
    need(not prior.reservations(manifest,START,END-START) and not any(raw[START-BASE:END-BASE]),"Occupied code island")
    route=sy["w31_wait_route"];leaf=sy["w31_read_resident"]
    need(route==dict(pc=START,bytes=44) and leaf==dict(pc=START+44,bytes=10),"Different reader arrangement")
    for k,(pc,op) in SITES.items():
        need(ref[".rw_"+k]==(pc,bytes.fromhex(op)) and raw[pc-BASE:pc-BASE+4]==bytes.fromhex(op),"Different original decisions")
        need(sec[".rw_"+k]==(pc,jal(pc,START,0)) and sy["w31_"+k]==dict(pc=pc,bytes=4),"Wrong stationary hook")
    need(raw[RETRY-4-BASE:RETRY-BASE]==jal(RETRY-4,DELAY,1),"Lost original 100-delay link")
    body=bytes.fromhex("130101ff232611002324a100")+jal(START+12,START+44,1)+bytes.fromhex("93070500032581008320c1001301010163840700")+jal(START+36,SPAN,0)+jal(START+40,WAIT,0)
    need(sec[".rw_route"]==(START,body) and sec[".rw_text"]==(START+44,bytes.fromhex("3745903e0325c5698280")),"Different read, branch, register save or native joins")
    end=0
    for pc,v in sorted(sec.values()):
        i=pc-BASE;need(end<=i and code[end:i]==raw[end:i] and code[i:i+len(v)]==v,"Unapproved CODE edit");end=i+len(v)
    need(code[end:]==raw[end:],"Different CODE tail")
    off=cold.image.DESCRIPTOR_OFFSET+64;need(old[:off]==data[:off] and old[off+32:]==data[off+32:] and old[off:off+32].hex()==digest(raw) and data[off:off+32].hex()==digest(code),"Unexpected raw DATA change")
    return overlap(raw,code)

def build(td):
    d=td/"parent";d.mkdir();prod,_,parent,b=prev.build(d);need(b==get(W30/"PAIR.json")["build"],"Previous experiment changed")
    rs,rsy,relf=link(td/"orig",True);need((rs,rsy,relf)==link(td/"orig2",True),"Native fragments not reproducible")
    sec,sy,elf=link(td/"one",False);need((sec,sy,elf)==link(td/"two",False),"Candidate not reproducible")
    raw,old=parent;tmp=bytearray(raw)
    for pc,v in rs.values():need(prod[0][pc-BASE:pc-BASE+len(v)]==v,"Unexpected shipping decisions")
    for pc,v in sec.values():tmp[pc-BASE:pc-BASE+len(v)]=v
    code=bytes(tmp);prefix=old[:cold.image.DESCRIPTOR_OFFSET];data=prefix+cold.image.descriptor(code,prefix)
    mf=cold.parent.i["RAW"]/"manifest.json";m=get(mf);need(sha(mf)==b["manifest"],"Changed reservation map")
    owner=validate(parent,(code,data),rs,sec,sy,m)
    controls={"first":FIRST,"retry":RETRY,"native-delay":RETRY-4,"wait-argument":WAIT,"native-span":SPAN,"leaf":START+44,
              "save":START,"reader-link":START+12,"restore":START+28,"test":START+32,"span-join":START+36,"wait-join":START+40,
              "leaf-return":START+52,"island-tail":END-4,"earlier-setup":owner["pc"]+2,"W30-force":0x8400dad4,"RX-order":0x8405402c}
    refusals=[]
    for k,pc in controls.items():
        v=bytearray(code);v[pc-BASE]^=4;v=bytes(v)
        try:validate(parent,(v,prefix+cold.image.descriptor(v,prefix)),rs,sec,sy,m)
        except ValueError:refusals.append(k)
        else:raise ValueError("Structural check accepted "+k)
    lock=(ROOT/"firmware/source-lock.json").read_bytes()
    try:cold.parent.checker.selected_pair(code,data,"mt7996-native-cold-v3",lock,lock,b["source_lock"])
    except ValueError as e:need(str(e)=="Selected raw CODE/DATA pin mismatch","Wrong shipping decision")
    else:raise ValueError("Experimental firmware was selected")
    rec=dict(parent=sha(W30/"PAIR.json"),parent_code=digest(raw),parent_data=digest(old),code=digest(code),data=digest(data),elf=elf,reference_elf=relf,
             source={f.name:sha(f) for f in FW.iterdir() if f.is_file()},source_lock=digest(lock),manifest=sha(mf),symbols=sy,
             sections={k:dict(pc=pc,bytes=len(v),sha256=digest(v)) for k,(pc,v) in sec.items()},superseded=owner,
             redigested_refusals=refusals,different_code_bytes=sum(x!=y for x,y in zip(raw,code,strict=True)))
    return prod,parent,(code,data),rec

def views():
    out={};r=get(HERE/"PAIR.json")["loader"]["rows"]
    for k,row in (("selected",r["parent"]),("parent",get(W30/"PAIR.json")["loader"]["rows"]["candidate"]),("child",r["candidate"])):
        data=tuple((CACHE/k/f).read_bytes() for f in ("CODE","DATA"));need(tuple(map(digest,data))==(row["copied"],row["runtime_data"]),"Loader output changed");out[k]=data
    return out

if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--export",action="store_true");ap.add_argument("--write",action="store_true");a=ap.parse_args()
    with TemporaryDirectory(dir="/dev/shm") as t:
        td=Path(t);ims,raw,r=prev.prev.prev.prev.pairs.publish(td,build,W30/"PAIR.json");f=HERE/"PAIR.json";s=json.dumps(r,sort_keys=True,indent=2)+"\n"
        if a.write:f.write_text(s)
        else:need(f.read_text()==s,"Different checked pair")
        if a.export:
            CACHE.mkdir(mode=0o700,exist_ok=False)
            for side,im in zip(("selected","parent","child"),ims,strict=True):
                d=CACHE/side;d.mkdir()
                for n,v in zip(("CODE","DATA"),im,strict=True):(d/n).write_bytes(v)
            for side,v in zip(("parent","child"),raw,strict=True):(CACHE/(side+".data")).write_bytes(v)
            for label,d in (("stock","orig"),("wait","one")):(CACHE/(label+".elf")).write_bytes((td/d/"wait.elf").read_bytes())
            views()
    print("W31 checked CODE:",r["build"]["code"],flush=True)
