"""Rebuild the checked W22 parent; publish two genuine JALs and a source-built band cursor writer."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent
W22=HERE.with_name("2026-12-05-npu-buffer-ownership");sys.path.insert(0,str(W22))
import buffer_pair as prior
from buffer_pair import BASE,ROOT,cold,digest,get,need,sha

FW=ROOT/"firmware/npu/band-handoff"
CACHE=Path("/run/user")/str(os.getuid())/"w1700k-band-handoff-23"
PARENT="e9ca8ede0b929cd86617392c7fcecf0fddebf25596352abc0682759168069d54"
PUBLISH,ORIGINAL,FORWARD=0x84057200,0x8400f1b4,0x8400f1ea
CALLS={".band_batch_call":0x84009f58,".band_partial_call":0x84009f9e}
STATIONARY={".band_record":(0x8400f386,94),".band_special":(0x8400f508,8)}
VMA={**CALLS,**{n:v[0] for n,v in STATIONARY.items()},".band_publish":PUBLISH}


def link(td):
    td.mkdir()
    flags=["clang","--target=riscv32","-march=rv32imac","-mabi=ilp32","-Os","-Wall","-Wextra","-Werror","-ffreestanding",
           "-fno-stack-protector","-fno-builtin","-fno-pic","-mno-relax","-msmall-data-limit=0"]
    with patch.object(prior,"FW",FW):
        for name in ("publisher.c","record.S","calls.S"):
            prior.sandbox(td,[*flags,"-I/startup","-c","/buffer/"+name,"-o",name+".o"])
        prior.sandbox(td,[*flags,"-nostdlib","--ld-path=/linker/ld.lld","-Wl,--no-relax,--build-id=none,-T,/buffer/handoff.ld",
                          "publisher.c.o","record.S.o","calls.S.o","-o","band.elf"])
    f=td/"band.elf"
    with f.open("rb") as fd:
        e=ELFFile(fd);need((e.elfclass,e.little_endian,e["e_machine"],e["e_entry"])==(32,True,"EM_RISCV",PUBLISH),"Unexpected ELF")
        sections={s.name:s for s in e.iter_sections() if s["sh_flags"]&2 and s["sh_size"]}
        need(set(sections)==set(VMA) and all(s["sh_flags"]==6 and s["sh_addr"]==VMA[n] for n,s in sections.items()),"Unexpected linked range")
        for n,(pc,size) in STATIONARY.items():need(sections[n]["sh_size"]==size,"Stationary range moved: "+n)
        symbols=e.get_section_by_name(".symtab")
        need(symbols.get_symbol_by_name("w23_record_tail")[0]["st_value"]==0x8400f3c8,"Changed field-encoder continuation")
        func,=symbols.get_symbol_by_name("w23_band_publish")
        need(func["st_value"]==PUBLISH and 0<func["st_size"]==sections[".band_publish"]["sh_size"]<=0x200,"Wrong C publisher extent")
        return {n:s.data() for n,s in sections.items()},sha(f)


def verify(raw,code,old,data,secs,manifest):
    need(digest(raw)==PARENT and len(raw)==len(code) and len(old)==len(data),"Wrong parent or extent")
    body=secs[".band_publish"];j=PUBLISH-BASE
    need(raw[j:j+0x200]==bytes(0x200) and not prior.reservations(manifest,PUBLISH,0x200),"Publisher window occupied")
    need(code[j:j+len(body)]==body and 0<len(body)<=0x200,"Wrong publisher")
    for name,(pc,size) in STATIONARY.items():
        i=pc-BASE;need(len(secs[name])==size and raw[i:i+size]==secs[name]==code[i:i+size],"Byte identity failed at "+name)
    spans=[(j,j+len(body))]
    for name,at in CALLS.items():
        pos=at-BASE
        need(raw[pos:pos+4]==cold.image.jal(at,ORIGINAL,1) and secs[name]==code[pos:pos+4]==cold.image.jal(at,PUBLISH,1),"Wrong call or link at "+name)
        spans.append((pos,pos+4))
    prev=0
    for lo,hi in sorted(spans):
        need(prev<=lo<hi and raw[prev:lo]==code[prev:lo],"CODE changes outside command scope");prev=hi
    need(raw[prev:]==code[prev:],"Unexpected change after publisher")
    lo=cold.image.DESCRIPTOR_OFFSET+64
    need(old[:lo]==data[:lo] and old[lo+32:]==data[lo+32:] and
         (old[lo:lo+32].hex(),data[lo:lo+32].hex())==(digest(raw),digest(code)),"Wrong DATA interval")


def build(td):
    t=td/"parent";t.mkdir()
    prod,_,parent,pm=prior.build(t)
    need(pm==get(W22/"PAIR.json")["build"],"W22 parent rebuild differs")
    secs,elf=link(td/"one");need((secs,elf)==link(td/"two"),"Nonreproducible band ELF")
    raw,old=parent;x=bytearray(raw);m=get(cold.parent.i["RAW"]/"manifest.json")
    for name,fragment in secs.items():
        i=VMA[name]-BASE;x[i:i+len(fragment)]=fragment
    code=bytes(x);prefix=old[:cold.image.DESCRIPTOR_OFFSET];data=prefix+cold.image.descriptor(code,prefix)
    verify(raw,code,old,data,secs,m);refused=[]
    for name,at in (("real-pop",0x84004c16),("runtime-pop-call",0x84009e74),("forward-call",0x84009eb6),
                    ("startup-gate",0x8400ec7e),("rx-publish-fence",0x8405402e),("old-publisher",ORIGINAL),
                    ("record-prefix",0x8400f386),("special-record",0x8400f508),("writer-owner",0x8400f3ee),
                    ("batch-call",CALLS[".band_batch_call"]),("partial-call",CALLS[".band_partial_call"]),
                    ("body",PUBLISH),("after-body",PUBLISH+len(secs[".band_publish"]))):
        altered=bytearray(code);altered[at-BASE]^=0x10;altered=bytes(altered)
        try:verify(raw,altered,old,prefix+cold.image.descriptor(altered,prefix),secs,m)
        except ValueError:refused.append(name)
        else:raise ValueError("Accepted invalid re-digested change: "+name)
    lock=(ROOT/"firmware/source-lock.json").read_bytes()
    try:cold.parent.checker.selected_pair(code,data,"mt7996-native-cold-v3",lock,lock,pm["source_lock"])
    except ValueError as x:need(str(x)=="Selected raw CODE/DATA pin mismatch","Unexpected production rejection")
    else:raise ValueError("Experiment selected by production checker")
    record=dict(parent=sha(W22/"PAIR.json"),parent_code=digest(raw),parent_data=digest(old),code=digest(code),data=digest(data),
                elf=elf,source_lock=digest(lock),sources={f.name:sha(f) for f in FW.iterdir() if f.is_file()},
                sections={n:dict(pc=VMA[n],bytes=len(b),sha256=digest(b),stationary=n in STATIONARY) for n,b in secs.items()},
                calls=[dict(site=at,original=ORIGINAL,target=PUBLISH,link=at+4) for at in CALLS.values()],redigested_refusals=refused)
    return prod,parent,(code,data),record


def publish(td,builder=build,predecessor=W22/"PAIR.json"):
    prod,parent,child,info=builder(td);left=td/"old-load";right=td/"new-load";left.mkdir();right.mkdir()
    selected,oldview,old=cold.parent.publication(left,prod,parent)
    other,newview,new=cold.parent.publication(right,prod,child)
    need(selected==other and old==get(predecessor)["loader"],"Independent predecessor publication differs")
    binary=cold.parent.BASE/"publication/gate-loader/test";mixed={}
    for name,(c,d) in {"parent-code-new-data":(parent[0],child[1]),"new-code-parent-data":(child[0],parent[1])}.items():
        sub=td/name;sub.mkdir();(sub/"CODE").write_bytes(c);(sub/"DATA").write_bytes(d)
        res=subprocess.run([binary,sub/"CODE",sub/"DATA",sub,name,"-22"],text=True,capture_output=True,check=True,timeout=60)
        row=json.loads(res.stdout);need(row["result"]==-22 and not any(row[k] for k in ("copies","io_reads","io_writes","exposed","published","module_pins","random_calls"))
            and (sub/"CODE-copied.bin").read_bytes()==b"\xa5"*len(c) and (sub/"DATA-published.bin").read_bytes()==b"\xa5"*len(d),"Wrong-pair side effects")
        mixed[name]=row
    return (selected,oldview,newview),(parent[1],child[1]),dict(build=info,loader=new,mixed=mixed,physical=False,production_selected=False)


def views(cache=CACHE):
    r=get(HERE/"PAIR.json");prev=get(W22/"PAIR.json")["loader"]["rows"]["candidate"];out={}
    for name,expect in (("selected",r["loader"]["rows"]["parent"]),("parent",prev),("child",r["loader"]["rows"]["candidate"])):
        pair=tuple((cache/name/n).read_bytes() for n in ("CODE","DATA"))
        need(tuple(map(digest,pair))==(expect["copied"],expect["runtime_data"]),"Wrong checked view: "+name);out[name]=pair
    return out


if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--write",action="store_true");p.add_argument("--export",type=Path);a=p.parse_args()
    with TemporaryDirectory(dir="/dev/shm") as tmp:
        td=Path(tmp);images,raw_inputs,r=publish(td);s=json.dumps(r,sort_keys=True,indent=2)+"\n";f=HERE/"PAIR.json"
        if a.write:f.write_text(s)
        else:need(f.read_bytes()==s.encode(),"Different band pair")
        if a.export:
            a.export.mkdir(mode=0o700,exist_ok=False)
            for name,pair in zip(("selected","parent","child"),images,strict=True):
                sub=a.export/name;sub.mkdir()
                for kind,b in zip(("CODE","DATA"),pair,strict=True):(sub/kind).write_bytes(b)
            for n,b in zip(("parent","child"),raw_inputs,strict=True):(a.export/(n+".data")).write_bytes(b)
            (a.export/"band.elf").write_bytes((td/"one/band.elf").read_bytes());views(a.export)
    print("New band publisher:",r["build"]["sections"][".band_publish"]["bytes"],"bytes; two real call edits, 102 byte-identical packing bytes")
