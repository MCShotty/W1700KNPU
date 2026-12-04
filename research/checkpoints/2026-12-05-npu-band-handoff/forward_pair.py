"""Link the full C band writer separately so its behavior can be compared to the stationary writer."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from elftools.elf.elffile import ELFFile
import handoff_pair as base
from handoff_pair import HERE,ROOT,BASE,cold,prior,get,sha,digest,need

FW=ROOT/"firmware/npu/band-forward";ROLE=HERE/"workers/01-band-forward"
CACHE=base.CACHE.with_name("w1700k-band-forward-23")
SITE,TARGET,END=0x84009eb6,0x84057400,0x84058000


def link(td):
    td.mkdir()
    flags=["clang","--target=riscv32","-march=rv32imac","-mabi=ilp32","-Os","-Wall","-Wextra","-Werror","-ffreestanding",
           "-fno-stack-protector","-fno-builtin","-fno-pic","-mno-relax","-msmall-data-limit=0"]
    with patch.object(prior,"FW",FW):
        for n in ("forward.c","entry.S"):prior.sandbox(td,[*flags,"-I/startup","-c","/buffer/"+n,"-o",n+".o"])
        prior.sandbox(td,[*flags,"-nostdlib","--ld-path=/linker/ld.lld","-Wl,--no-relax,--build-id=none,-T,/buffer/forward.ld",
                          "entry.S.o","forward.c.o","-o","forward.elf"])
    f=td/"forward.elf"
    with f.open("rb") as fd:
        elf=ELFFile(fd);sec={s.name:s for s in elf.iter_sections() if s["sh_flags"]&2 and s["sh_size"]}
        need((elf["e_entry"],elf.elfclass,elf["e_machine"],elf.little_endian)==(TARGET,32,"EM_RISCV",True) and
             set(sec)=={".forward_call",".forward_text",".forward_constants"},"Unexpected writer ELF")
        call,body,table=(sec[n] for n in (".forward_call",".forward_text",".forward_constants"))
        sym,=elf.get_section_by_name(".symtab").get_symbol_by_name("w23_band_forward")
        need(call["sh_addr"]==SITE and call["sh_size"]==4 and sym["st_value"]==body["sh_addr"]==TARGET and
             0<sym["st_size"]<=body["sh_size"] and body["sh_flags"]==call["sh_flags"]==6 and table["sh_flags"]==2 and
             TARGET+body["sh_size"]<=table["sh_addr"] and table["sh_addr"]+table["sh_size"]<=END,"Unbound forward sections")
        return {n:(s["sh_addr"],s.data()) for n,s in sec.items()},sha(f),sym["st_size"]


def validate(raw,new,old,data,sections,m):
    parent=get(HERE/"PAIR.json")["build"]
    need(digest(raw)==parent["code"] and digest(old)==parent["data"] and len(raw)==len(new) and len(old)==len(data),"Incorrect publisher-parent pair")
    need(not prior.reservations(m,TARGET,END-TARGET) and raw[TARGET-BASE:END-BASE]==bytes(END-TARGET),"Forward window occupied")
    need(raw[SITE-BASE:SITE-BASE+4]==cold.image.jal(SITE,base.FORWARD,1) and sections[".forward_call"][1]==cold.image.jal(SITE,TARGET,1),
         "Changed genuine forward call or link")
    prev=0
    for at,b in sorted(sections.values()):
        off=at-BASE
        need(prev<=off and raw[prev:off]==new[prev:off] and new[off:off+len(b)]==b,"Unapproved code or constants change");prev=off+len(b)
    need(raw[prev:]==new[prev:],"Unexpected CODE delta after writer")
    d=cold.image.DESCRIPTOR_OFFSET+64
    need(old[:d]==data[:d] and old[d+32:]==data[d+32:] and (old[d:d+32].hex(),data[d:d+32].hex())==(digest(raw),digest(new)),"Changed raw DATA")


def build(td):
    prior_dir=td/"publisher";prior_dir.mkdir();prod,_,parent,pm=base.build(prior_dir)
    need(pm==get(HERE/"PAIR.json")["build"],"Parent publisher rebuild differs")
    for src,dst in (("routine.c","forward.c"),("routine.h","forward.h")):
        need((ROLE/src).read_bytes().replace(b'#include "routine.h"',b'#include "forward.h"')==(FW/dst).read_bytes(),"Qualified source changed")
    secs,elf,n=link(td/"one")
    need((secs,elf,n)==link(td/"two"),"Nonreproducible writer link")
    raw,old=parent;buf=bytearray(raw)
    for at,b in secs.values():buf[at-BASE:at-BASE+len(b)]=b
    code=bytes(buf);prefix=old[:cold.image.DESCRIPTOR_OFFSET];data=prefix+cold.image.descriptor(code,prefix)
    m=get(cold.parent.i["RAW"]/"manifest.json");validate(raw,code,old,data,secs,m);refused=[]
    for label,at in (("batch",0x84009f58),("partial",0x84009f9e),("pop",0x84009e74),("hart2-gate",0x8400ec7e),
                     ("fences",0x8405402e),("native-writer",base.FORWARD),("record",0x8400f386),("full-call",SITE),
                     ("c-body",TARGET),("constants",secs[".forward_constants"][0]),("past-window",END)):
        mutate=bytearray(code);mutate[at-BASE]^=0x10;mutate=bytes(mutate)
        try:validate(raw,mutate,old,prefix+cold.image.descriptor(mutate,prefix),secs,m)
        except ValueError:refused.append(label)
        else:raise ValueError("Accepted forbidden re-digested delta: "+label)
    lock=(ROOT/"firmware/source-lock.json").read_bytes()
    try:cold.parent.checker.selected_pair(code,data,"mt7996-native-cold-v3",lock,lock,pm["source_lock"])
    except ValueError as e:need(str(e)=="Selected raw CODE/DATA pin mismatch","Unexpected selection result")
    else:raise ValueError("Experimental writer passed production selection")
    r=dict(parent=sha(HERE/"PAIR.json"),parent_code=digest(raw),parent_data=digest(old),code=digest(code),data=digest(data),elf=elf,
           source_lock=digest(lock),function_bytes=n,site=SITE,target=TARGET,link=SITE+4,original=base.FORWARD,
           sections={k:dict(pc=at,bytes=len(b),sha256=digest(b)) for k,(at,b) in secs.items()},
           source={f.name:sha(f) for f in FW.iterdir() if f.is_file()},proposal=sha(ROLE/"routine.c"),redigested_refusals=refused)
    return prod,parent,(code,data),r


def views(cache=CACHE):
    r=get(HERE/"FULL_PAIR.json");parent=get(HERE/"PAIR.json")["loader"]["rows"]["candidate"];out={}
    for n,row in (("selected",r["loader"]["rows"]["parent"]),("parent",parent),("child",r["loader"]["rows"]["candidate"])):
        pair=tuple((cache/n/k).read_bytes() for k in ("CODE","DATA"))
        need(tuple(map(digest,pair))==(row["copied"],row["runtime_data"]),"Wrong full-writer publication");out[n]=pair
    return out


if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--write",action="store_true");p.add_argument("--export",type=Path);a=p.parse_args()
    with TemporaryDirectory(dir="/dev/shm") as tmp:
        td=Path(tmp);images,rawdata,r=base.publish(td,build,HERE/"PAIR.json")
        s=json.dumps(r,sort_keys=True,indent=2)+"\n";dest=HERE/"FULL_PAIR.json"
        if a.write:dest.write_text(s)
        else:need(s.encode()==dest.read_bytes(),"Different full-writer pair")
        if a.export:
            a.export.mkdir(mode=0o700,exist_ok=False)
            for n,pair in zip(("selected","parent","child"),images,strict=True):
                sub=a.export/n;sub.mkdir()
                for name,b in zip(("CODE","DATA"),pair,strict=True):(sub/name).write_bytes(b)
            for n,b in zip(("parent","child"),rawdata,strict=True):(a.export/(n+".data")).write_bytes(b)
            (a.export/"forward.elf").write_bytes((td/"one/forward.elf").read_bytes());views(a.export)
    print("Full writer:",r["build"]["function_bytes"],"bytes,",r["build"]["code"])
