"""Build and publish a W26 descendant implementing ordinary secondary CPU-held ID return."""
import argparse
import json
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent
W26=HERE.with_name("2026-12-05-npu-pool-init");sys.path.insert(0,str(W26))
import pool_pair as w26
from pool_pair import ROOT,BASE,prior,cold,pairs,need,digest,sha,get
FW=ROOT/"firmware/npu/secondary-return"
CACHE=w26.CACHE.with_name("w1700k-secondary-return-27")
PUBLIC,SITE,JOIN,POP=0x84004d0e,0x84004d22,0x84004d5a,0x84004d80
SELECT,BODY,END=0x84059800,0x8405981c,0x84059c00
SEC={".put_hook":(SITE,"w27_hook"),".put_select":(SELECT,"w27_select"),".put_text":(BODY,"w27_put_owned")}
FIRST=bytes.fromhex("9387017e")
CALLS=(0x8400b100,0x8400b4e0,0x8400b766,0x8400b894,0x8400bda2,0x8400beb4)
PARENT="633ffee99d979972924b0df35c8d41af48395c3f19cc79b1301bbed55740d91a"


def link(d):
    d.mkdir()
    flags=["clang","--target=riscv32","-march=rv32imac","-mabi=ilp32","-Os","-Wall","-Wextra","-Werror","-ffreestanding",
           "-fno-builtin","-fno-pic","-fno-stack-protector","-mno-relax","-msmall-data-limit=0"]
    with patch.object(prior,"FW",FW):
        for n in ("put.S","put.c"):
            prior.sandbox(d,[*flags,"-I/startup","-c","/buffer/"+n,"-o",n+".o"])
        prior.sandbox(d,[*flags,"-nostdlib","--ld-path=/linker/ld.lld","-Wl,--no-relax,--no-undefined,--build-id=none,-T,/buffer/put.ld",
                         "put.S.o","put.c.o","-o","put.elf"])
    file=d/"put.elf"
    with file.open("rb") as fd:
        e=ELFFile(fd);secs={s.name:s for s in e.iter_sections() if s["sh_flags"]&2 and s["sh_size"]}
        need((e.elfclass,e.little_endian,e["e_machine"],e["e_entry"])==(32,True,"EM_RISCV",SITE) and set(secs)==set(SEC),"Unexpected linked ELF")
        for name,(a,symbol) in SEC.items():
            s=secs[name];fn,=e.get_section_by_name(".symtab").get_symbol_by_name(symbol)
            need((s["sh_addr"],s["sh_flags"],fn["st_value"],fn["st_size"])==(a,6,a,s["sh_size"]),"Unexpected function range")
        return {k:s.data() for k,s in secs.items()},sha(file)


def validate(raw,new,old,data,sec,manifest):
    b=get(W26/"PAIR.json")["build"];jal=cold.image.jal
    need(b["code"]==PARENT==digest(raw) and b["data"]==digest(old) and len(raw)==len(new) and len(old)==len(data),"Incorrect direct parent")
    need(not prior.reservations(manifest,SELECT,END-SELECT) and raw[SELECT-BASE:END-BASE]==bytes(END-SELECT),"Not a free firmware range")
    word=lambda pc:raw[pc-BASE:pc-BASE+4]
    need(word(SITE-4)==jal(SITE-4,w26.prev.ACQUIRE,1) and word(SITE)==FIRST and word(POP-4)==jal(POP-4,w26.prev.RELEASE,0),"Wrong original prologue or tail")
    want=struct.pack("<II",0x00051a63,0x00040513)+jal(SELECT+8,BODY,1)+struct.pack("<I",0x00050793)+jal(SELECT+16,JOIN,0)+FIRST+jal(SELECT+24,SITE+4,0)
    need(sec[".put_hook"]==jal(SITE,SELECT,0) and sec[".put_select"]==want and 0<len(sec[".put_text"])<=END-BODY,"Wrong normal or preserved native selector")
    last=0
    for k,(pc,_) in sorted(SEC.items(),key=lambda x:x[1][0]):
        i=pc-BASE;v=sec[k];need(last<=i and new[last:i]==raw[last:i] and new[i:i+len(v)]==v,"Extra or altered image change")
        last=i+len(v)
    need(new[last:]==raw[last:],"Unexpected image tail")
    idx=cold.image.DESCRIPTOR_OFFSET+64
    need(old[:idx]==data[:idx] and old[idx+32:]==data[idx+32:] and (old[idx:idx+32].hex(),data[idx:idx+32].hex())==(digest(raw),digest(new)),"Raw DATA mismatch")


def build(td):
    d=td/"w26";d.mkdir();prod,_,prev,rec=w26.build(d)
    need(rec==get(W26/"PAIR.json")["build"],"W26 rebuild differs")
    sec,elf=link(td/"one");need((sec,elf)==link(td/"two"),"Nonreproducible secondary return")
    raw,old=prev;buf=bytearray(raw)
    for k,(a,_) in SEC.items():buf[a-BASE:a-BASE+len(sec[k])]=sec[k]
    new=bytes(buf);prefix=old[:cold.image.DESCRIPTOR_OFFSET];data=prefix+cold.image.descriptor(new,prefix)
    mp=cold.parent.i["RAW"]/"manifest.json";m=get(mp);need(sha(mp)==rec["manifest"],"Different manifest")
    validate(raw,new,old,data,sec,m)
    controls={"public":PUBLIC,"native-acquire":SITE-4,"return-hook":SITE,"native-next":SITE+4,"native-mask":JOIN,
              "cursor-store":0x84004d6e,"release-tail":POP-4,"selected-secondary-entry":POP,"selected-second-hook":0x84004d92,
              "regular-put":w26.prev.SITE,"w26-builder":w26.LOOPS["regular"][0],"rx-fence":0x8405402e,"selection":SELECT,
              "call":SELECT+8,"resume":SELECT+16,"displaced":SELECT+20,"C-entry":BODY,"past-body":BODY+len(sec[".put_text"])}
    refused=[]
    for k,pc in controls.items():
        v=bytearray(new);v[pc-BASE]^=4;v=bytes(v)
        try:validate(raw,v,old,prefix+cold.image.descriptor(v,prefix),sec,m)
        except ValueError:refused.append(k)
        else:raise ValueError("Accepted changed "+k)
    lock=(ROOT/"firmware/source-lock.json").read_bytes()
    try:cold.parent.checker.selected_pair(new,data,"mt7996-native-cold-v3",lock,lock,rec["source_lock"])
    except ValueError as exc:need(str(exc)=="Selected raw CODE/DATA pin mismatch","Unexpected selection result")
    else:raise ValueError("Production selected experimental output")
    info=dict(parent=sha(W26/"PAIR.json"),parent_code=digest(raw),parent_data=digest(old),code=digest(new),data=digest(data),
              elf=elf,manifest=sha(mp),source_lock=digest(lock),different_code_bytes=sum(a!=b for a,b in zip(raw,new,strict=True)),
              source={f.name:sha(f) for f in FW.iterdir() if f.is_file()},bus_header=sha(prior.previous.FW/"w19.h"),
              sections={k:dict(pc=a,bytes=len(sec[k]),sha256=digest(sec[k]),symbol=s) for k,(a,s) in SEC.items()},
              preserved_native_mask=JOIN,redigested_refusals=refused)
    return prod,prev,(new,data),info


def views():
    r=get(HERE/"PAIR.json");rows=r["loader"]["rows"];base=get(W26/"PAIR.json")["loader"]["rows"];out={}
    for side,ref in (("selected",rows["parent"]),("parent",base["candidate"]),("child",rows["candidate"])):
        out[side]=tuple((CACHE/side/n).read_bytes() for n in ("CODE","DATA"))
        need(tuple(map(digest,out[side]))==(ref["copied"],ref["runtime_data"]),"Unverified publication "+side)
    return out


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--export",action="store_true");ap.add_argument("--write",action="store_true");a=ap.parse_args()
    with TemporaryDirectory(dir="/dev/shm") as tmp:
        td=Path(tmp);ims,raw,r=pairs.publish(td,build,W26/"PAIR.json")
        s=json.dumps(r,sort_keys=True,indent=2)+"\n";out=HERE/"PAIR.json"
        if a.write:out.write_text(s)
        else:need(out.read_text()==s,"Pair differs")
        if a.export:
            CACHE.mkdir(mode=0o700,exist_ok=False)
            for side,image in zip(("selected","parent","child"),ims,strict=True):
                d=CACHE/side;d.mkdir()
                for k,v in zip(("CODE","DATA"),image,strict=True):(d/k).write_bytes(v)
            for name,v in zip(("parent","child"),raw,strict=True):(CACHE/(name+".data")).write_bytes(v)
            (CACHE/"put.elf").write_bytes((td/"one/put.elf").read_bytes());views()
    print("Checked W27 secondary return:",r["build"]["code"])
