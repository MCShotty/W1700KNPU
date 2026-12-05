"""Build the ordinary outer RX service on the W23 pair and verify the actual loader publication."""
import argparse
import json
import os
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
W23 = HERE.with_name("2026-12-05-npu-band-handoff")
sys.path.insert(0, str(W23))
import forward_pair as parent
import handoff_pair as pairs
from handoff_pair import BASE, ROOT, cold, digest, get, need, prior, sha

FW = ROOT/"firmware/npu/outer-service"
CACHE = Path("/run/user")/str(os.getuid())/"w1700k-outer-service-24"
PUBLIC, DISPATCH, BODY, LIMIT = 0x84009da4, 0x84058800, 0x84058814, 0x84058c00
PARENT = "55b5e9ad759c7b4b0b8af32e8ff560b41c0726207d06614baf92d5c4c13500ac"
EXT = {"native_pop_id":0x84004c16, "native_put_id":0x84004b96, "native_empty_diag":0x8400bad6,
       "w23_band_forward":parent.TARGET, "w23_band_publish":pairs.PUBLISH, "w24_native_after_first":PUBLIC+4}
SECTIONS = {".outer_entry":PUBLIC, ".outer_dispatch":DISPATCH, ".outer_text":BODY}
PROLOGUE = bytes.fromhex("13172500")


def link(where):
    where.mkdir()
    flags = ["clang","--target=riscv32","-march=rv32imac","-mabi=ilp32","-Os","-Wall","-Wextra","-Werror",
             "-ffreestanding","-fno-stack-protector","-fno-builtin","-fno-pic","-mno-relax","-msmall-data-limit=0"]
    with patch.object(prior,"FW",FW):
        for name in ("outer.c","entry.S"):
            prior.sandbox(where,[*flags,"-I/startup","-c","/buffer/"+name,"-o",name+".o"])
        prior.sandbox(where,[*flags,"-nostdlib","--ld-path=/linker/ld.lld","-Wl,--no-relax,--no-undefined,--build-id=none,-T,/buffer/outer.ld",
                             "entry.S.o","outer.c.o","-o","outer.elf"])
    file = where/"outer.elf"
    with file.open("rb") as fd:
        e = ELFFile(fd)
        need((e["e_machine"],e.elfclass,e.little_endian,e["e_entry"])==("EM_RISCV",32,True,PUBLIC),"Wrong RV32 ELF")
        secs = {s.name:s for s in e.iter_sections() if s["sh_flags"] & 2 and s["sh_size"]}
        need(set(secs)==set(SECTIONS) and all(s["sh_addr"]==SECTIONS[n] and s["sh_flags"]==6 for n,s in secs.items()),
             "Unexpected section identity or permissions")
        sym=e.get_section_by_name(".symtab")
        for label,value in EXT.items():
            x,=sym.get_symbol_by_name(label)
            need(x["st_shndx"]=="SHN_ABS" and x["st_value"]==value,"Incorrect external "+label)
        body,=sym.get_symbol_by_name("w24_rx_service")
        need(body["st_value"]==BODY and body["st_size"]==secs[".outer_text"]["sh_size"] and 0<body["st_size"]<=LIMIT-BODY,
             "Wrong outer implementation extent")
        return {n:s.data() for n,s in secs.items()},sha(file)


def validate(raw,new,old,data,sections,manifest):
    pred=get(W23/"FULL_PAIR.json")["build"]
    need(digest(raw)==PARENT==pred["code"] and digest(old)==pred["data"] and len(raw)==len(new) and len(old)==len(data),
         "Wrong direct parent CODE/DATA pair")
    need(set(sections)==set(SECTIONS) and raw[DISPATCH-BASE:LIMIT-BASE]==bytes(LIMIT-DISPATCH) and
         not prior.reservations(manifest,DISPATCH,LIMIT-DISPATCH),"Unverified service range")
    at=PUBLIC-BASE
    need(raw[at:at+4]==PROLOGUE and sections[".outer_entry"]==cold.image.jal(PUBLIC,DISPATCH,0),"Wrong public entry")
    gate=sections[".outer_dispatch"]
    # sltiu a4,a0,2; beq a4,zero,+8; j service; original slli a4,a0,2; j public+4.
    need(gate==struct.pack("<2I",0x00253713,0x00070463)+cold.image.jal(DISPATCH+8,BODY,0)+PROLOGUE+
         cold.image.jal(DISPATCH+16,PUBLIC+4,0),"Selector changed the caller or the displaced fallback")
    need(0<len(sections[".outer_text"])<=LIMIT-BODY,"Out-of-window C service")
    last=0
    for n,pc in sorted(SECTIONS.items(),key=lambda item:item[1]):
        pos=pc-BASE;b=sections[n]
        need(last<=pos and raw[last:pos]==new[last:pos] and new[pos:pos+len(b)]==b,"Another instruction or section changed")
        last=pos+len(b)
    need(raw[last:]==new[last:],"Unapproved trailing CODE change")
    at=cold.image.DESCRIPTOR_OFFSET+64
    need(old[:at]==data[:at] and old[at+32:]==data[at+32:] and
         (old[at:at+32].hex(),data[at:at+32].hex())==(digest(raw),digest(new)),"Different DATA descriptor or content")
    for pc in (0x8400ed8e,0x8400edd8):
        need(raw[pc-BASE:pc-BASE+4]==cold.image.jal(pc,PUBLIC,1),"Native caller or its link changed")


def build(td):
    prev=td/"w23";prev.mkdir()
    prod,_,par,record=parent.build(prev)
    need(record==get(W23/"FULL_PAIR.json")["build"],"Full W23 rebuild changed")
    secs,elf=link(td/"one")
    need((secs,elf)==link(td/"two"),"Outer ELF is not reproducible")
    raw,old=par;buf=bytearray(raw)
    for name,b in secs.items():
        i=SECTIONS[name]-BASE;buf[i:i+len(b)]=b
    code=bytes(buf);prefix=old[:cold.image.DESCRIPTOR_OFFSET];data=prefix+cold.image.descriptor(code,prefix)
    mpath=cold.parent.i["RAW"]/"manifest.json";m=get(mpath)
    need(sha(mpath)==get(W23/"PRODUCTION.json")["raw"]["manifest.json"],"Wrong production manifest")
    validate(raw,code,old,data,secs,m)
    controls={"public":PUBLIC,"after-public":PUBLIC+4,"selector":DISPATCH,"fallback-restore":DISPATCH+12,
              "fallback-rejoin":DISPATCH+16,"c-entry":BODY,"past-c":BODY+len(secs[".outer_text"]),
              "two-band-caller":0x8400ed8e,"second-caller":0x8400edd8,"rx-ordering":0x8405402e,"real-pop":EXT["native_pop_id"],
              "writer":EXT["w23_band_forward"],"publisher":EXT["w23_band_publish"],"occupied-egress":0x84058000,
              "previous-publisher-call":0x84009f58,"checked-startup":0x8400ec7e}
    rejected=[]
    for label,pc in controls.items():
        corrupt=bytearray(code);corrupt[pc-BASE]^=4;corrupt=bytes(corrupt)
        try:validate(raw,corrupt,old,prefix+cold.image.descriptor(corrupt,prefix),secs,m)
        except ValueError:rejected.append(label)
        else:raise ValueError("Accepted rehashed invalid candidate: "+label)
    lock=(ROOT/"firmware/source-lock.json").read_bytes()
    try:cold.parent.checker.selected_pair(code,data,"mt7996-native-cold-v3",lock,lock,record["source_lock"])
    except ValueError as exc:need(str(exc)=="Selected raw CODE/DATA pin mismatch","Unexpected production gate result")
    else:raise ValueError("Experimental firmware selected for production")
    r=dict(parent=sha(W23/"FULL_PAIR.json"),parent_code=digest(raw),parent_data=digest(old),manifest=sha(mpath),
           code=digest(code),data=digest(data),elf=elf,source_lock=digest(lock),sources={p.name:sha(p) for p in FW.iterdir() if p.is_file()},
           worker_source=sha(W23/"workers/02-receive-service/routine.c"),externals=EXT,
           sections={n:dict(pc=SECTIONS[n],bytes=len(b),sha256=digest(b)) for n,b in secs.items()},
           caller_links={hex(pc):hex(pc+4) for pc in (0x8400ed8e,0x8400edd8)},fallback="original first instruction then native +4",
           source_selectors=[0,1],redigested_refusals=rejected)
    return prod,par,(code,data),r


def views(cache=CACHE):
    r=get(HERE/"PAIR.json");pred=get(W23/"FULL_PAIR.json")["loader"]["rows"]["candidate"]
    out={}
    for name,row in (("selected",r["loader"]["rows"]["parent"]),("parent",pred),("child",r["loader"]["rows"]["candidate"])):
        pair=tuple((cache/name/t).read_bytes() for t in ("CODE","DATA"))
        need((digest(pair[0]),digest(pair[1]))==(row["copied"],row["runtime_data"]),"Incorrect loader bytes for "+name)
        out[name]=pair
    return out


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("--write",action="store_true");ap.add_argument("--export",type=Path)
    args=ap.parse_args()
    with TemporaryDirectory(dir="/dev/shm") as tmp:
        td=Path(tmp);images,raw_data,r=pairs.publish(td,build,W23/"FULL_PAIR.json")
        s=json.dumps(r,sort_keys=True,indent=2)+"\n";dest=HERE/"PAIR.json"
        if args.write:dest.write_text(s)
        else:need(dest.read_text()==s,"Different loader or build evidence")
        if args.export:
            args.export.mkdir(mode=0o700,exist_ok=False)
            for name,pair in zip(("selected","parent","child"),images,strict=True):
                sub=args.export/name;sub.mkdir()
                for n,b in zip(("CODE","DATA"),pair,strict=True):(sub/n).write_bytes(b)
            for n,b in zip(("parent","child"),raw_data,strict=True):(args.export/(n+".data")).write_bytes(b)
            (args.export/"outer.elf").write_bytes((td/"one/outer.elf").read_bytes())
            views(args.export)
    print("Outer linked and checked by Linux loader:",r["build"]["code"])
