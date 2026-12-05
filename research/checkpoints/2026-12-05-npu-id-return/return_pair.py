"""Rebuild W24 and publish the source-owned normal RX ID return through the checked C loader."""
import argparse
import json
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent
W24=HERE.with_name("2026-12-05-npu-outer-service");sys.path.insert(0,str(W24))
import outer_pair as outer
from outer_pair import ROOT,BASE,cold,prior,pairs,digest,sha,get,need

FW=ROOT/"firmware/npu/id-return"
CACHE=outer.CACHE.with_name("w1700k-id-return-25")
PARENT="493f96396713f8d23fd77ad17dc2e40a56a23624f64b88642cc1c4ea784123ab"
PUBLIC,SITE,EPILOGUE,POP=0x84004b96,0x84004baa,0x84004c04,0x84004c16
ACQUIRE,RELEASE,HARTID=0x840064b4,0x8400651c,0x84004212
SELECT,BODY,END=0x84058c00,0x84058c18,0x84059000
SEC={".return_hook":SITE,".return_select":SELECT,".return_text":BODY}
FIRST=bytes.fromhex("83d6c17e")


def link(dest):
    dest.mkdir()
    flags=["clang","--target=riscv32","-march=rv32imac","-mabi=ilp32","-Os","-Wall","-Wextra","-Werror",
           "-ffreestanding","-fno-stack-protector","-fno-builtin","-fno-pic","-mno-relax","-msmall-data-limit=0"]
    with patch.object(prior,"FW",FW):
        for n in ("return.c","return.S"):
            prior.sandbox(dest,[*flags,"-I/startup","-c","/buffer/"+n,"-o",n+".o"])
        prior.sandbox(dest,[*flags,"-nostdlib","--ld-path=/linker/ld.lld",
                            "-Wl,--no-relax,--no-undefined,--build-id=none,-T,/buffer/return.ld","return.S.o","return.c.o","-o","return.elf"])
    file=dest/"return.elf"
    with file.open("rb") as f:
        e=ELFFile(f);s={v.name:v for v in e.iter_sections() if v["sh_flags"]&2 and v["sh_size"]}
        need((e.elfclass,e.little_endian,e["e_machine"],e["e_entry"])==(32,True,"EM_RISCV",SITE) and set(s)==set(SEC) and
             all(v["sh_addr"]==SEC[k] and v["sh_flags"]==6 for k,v in s.items()),"Different return ELF layout")
        sym=e.get_section_by_name(".symtab")
        for k,n in ((".return_hook","w25_after_acquire"),(".return_select","w25_select"),(".return_text","w25_put_owned")):
            v,=sym.get_symbol_by_name(n)
            need((v["st_value"],v["st_size"])==(SEC[k],s[k]["sh_size"]),"Different linked function extent")
        return {k:v.data() for k,v in s.items()},sha(file)


def validate(raw,code,old,data,sec,manifest):
    b=get(W24/"PAIR.json")["build"]
    need((digest(raw),digest(old))==(PARENT,b["data"]) and b["code"]==PARENT and len(raw)==len(code) and len(old)==len(data),
         "Different W24 raw pair")
    need(not prior.reservations(manifest,SELECT,END-SELECT) and raw[SELECT-BASE:END-BASE]==bytes(END-SELECT),"Service region is not free")
    jal=cold.image.jal
    need(set(sec)==set(SEC) and raw[SITE-BASE:SITE-BASE+4]==FIRST and sec[".return_hook"]==jal(SITE,SELECT,0) and
         raw[SITE-BASE-4:SITE-BASE]==jal(SITE-4,ACQUIRE,1) and raw[POP-BASE-4:POP-BASE]==jal(POP-4,RELEASE,0),"Incorrect native call/return extent")
    need(sec[".return_select"]==struct.pack("<II",0x00051863,0x00040513)+jal(SELECT+8,BODY,1)+jal(SELECT+12,EPILOGUE,0)+
         FIRST+jal(SELECT+20,SITE+4,0),"Selector failed to preserve normal or original continuation")
    need(0<len(sec[".return_text"])<=END-BODY,"Unbounded C body")
    last=0
    for k,pc in sorted(SEC.items(),key=lambda t:t[1]):
        i=pc-BASE;v=sec[k]
        need(last<=i and raw[last:i]==code[last:i] and code[i:i+len(v)]==v,"Unauthorized CODE delta")
        last=i+len(v)
    need(raw[last:]==code[last:],"Changed bytes beyond service")
    d=cold.image.DESCRIPTOR_OFFSET+64
    need(old[:d]==data[:d] and old[d+32:]==data[d+32:] and (old[d:d+32].hex(),data[d:d+32].hex())==(digest(raw),digest(code)),"Changed raw DATA outside CODE digest")


def build(td):
    parent=td/"w24";parent.mkdir()
    prod,_,previous,previous_info=outer.build(parent)
    need(previous_info==get(W24/"PAIR.json")["build"],"Full W24 rebuild changed")
    secs,elf=link(td/"one");need((secs,elf)==link(td/"two"),"ID return ELF failed reproducibility")
    raw,old=previous;buf=bytearray(raw)
    for k,b in secs.items():
        i=SEC[k]-BASE;buf[i:i+len(b)]=b
    code=bytes(buf);prefix=old[:cold.image.DESCRIPTOR_OFFSET];data=prefix+cold.image.descriptor(code,prefix)
    mp=cold.parent.i["RAW"]/"manifest.json";m=get(mp);need(sha(mp)==previous_info["manifest"],"Manifest drift")
    validate(raw,code,old,data,secs,m)
    controls={"public":PUBLIC,"acquire-link":SITE-4,"after-acquire":SITE,"next":SITE+4,"epilogue":EPILOGUE,"release-tail":POP-4,
              "native-pop":POP,"hart-leaf":HARTID,"acquire":ACQUIRE,"release":RELEASE,"selected-outer":outer.BODY,
              "selected-ordering":0x8405402e,"caller":0x84009f6c,"selector":SELECT,"c-target":SELECT+8,
              "return-to-epilogue":SELECT+12,"c-body":BODY,"past-body":BODY+len(secs[".return_text"])}
    rejected=[]
    for name,at in controls.items():
        x=bytearray(code);x[at-BASE]^=4;x=bytes(x)
        try:validate(raw,x,old,prefix+cold.image.descriptor(x,prefix),secs,m)
        except ValueError:rejected.append(name)
        else:raise ValueError("Accepted changed "+name)
    lock=(ROOT/"firmware/source-lock.json").read_bytes()
    try:cold.parent.checker.selected_pair(code,data,"mt7996-native-cold-v3",lock,lock,previous_info["source_lock"])
    except ValueError as e:need(str(e)=="Selected raw CODE/DATA pin mismatch","Wrong selector rejection")
    else:raise ValueError("Experimental pair passed production selection")
    record=dict(parent=sha(W24/"PAIR.json"),parent_code=digest(raw),parent_data=digest(old),code=digest(code),data=digest(data),
                elf=elf,manifest=sha(mp),source_lock=digest(lock),source={f.name:sha(f) for f in FW.iterdir() if f.is_file()},
                bus_header=sha(prior.previous.FW/"w19.h"),public=PUBLIC,acquire=ACQUIRE,acquire_link=SITE,release=RELEASE,
                native_epilogue=EPILOGUE,source_route="only normal completed native acquire",sources_executed_from_cpu_reset=False,
                sections={k:dict(pc=SEC[k],bytes=len(v),sha256=digest(v)) for k,v in secs.items()},redigested_refusals=rejected)
    return prod,previous,(code,data),record


def views(cache=CACHE):
    r=get(HERE/"PAIR.json");rows=r["loader"]["rows"];prev=get(W24/"PAIR.json")["loader"]["rows"]["candidate"];out={}
    for key,row in (("selected",rows["parent"]),("parent",prev),("child",rows["candidate"])):
        pair=tuple((cache/key/n).read_bytes() for n in ("CODE","DATA"))
        need(tuple(map(digest,pair))==(row["copied"],row["runtime_data"]),"Incorrect loader publication "+key)
        out[key]=pair
    return out


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");ap.add_argument("--export",type=Path);a=ap.parse_args()
    with TemporaryDirectory(dir="/dev/shm") as tmp:
        td=Path(tmp);images,raw,r=pairs.publish(td,build,W24/"PAIR.json")
        s=json.dumps(r,sort_keys=True,indent=2)+"\n";dst=HERE/"PAIR.json"
        if a.write:dst.write_text(s)
        else:need(s==dst.read_text(),"Return publication differs")
        if a.export:
            a.export.mkdir(mode=0o700,exist_ok=False)
            for name,pair in zip(("selected","parent","child"),images,strict=True):
                sub=a.export/name;sub.mkdir()
                for n,v in zip(("CODE","DATA"),pair,strict=True):(sub/n).write_bytes(v)
            for n,v in zip(("parent","child"),raw,strict=True):(a.export/(n+".data")).write_bytes(v)
            (a.export/"return.elf").write_bytes((td/"one/return.elf").read_bytes());views(a.export)
    print("Published checked return pair",r["build"]["code"])
