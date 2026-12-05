"""Build the two stationary scalar setters and check all permitted differences to the immediate W29 parent."""
import argparse
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent;W29=HERE.with_name("2026-12-05-npu-bootstrap-delivery");sys.path.insert(0,str(W29))
import delivery_pair as prev
from delivery_pair import ROOT,BASE,cold,prior,get,need,sha,digest
FW=ROOT/"firmware/npu/bootstrap-scalars";CACHE=prev.CACHE.with_name("w1700k-bootstrap-scalars-30")
PARENT="b1db7bdaff2a5ebbee1f2fde60571fc1030878cd58df1eb3d50c1025be177713"
START=0x8405c800;END=0x8405d000
PUBLIC={"force":(0x8400dace,100),"band0":(0x8400dcc0,26)}
SITES={"band":(0x8400dcc2,"band_line",12),"store":(0x8400dad4,"flag_store",None),"first":(0x8400dae0,"flag_read",15),
       "second":(0x8400db0a,"flag_read",15),"third":(0x8400db0e,"flag_read",15)}
NATIVE={"force":"a7a231717bb352d20633d8d9bb94f7c22282f9efa02b0bb4ee9668373da9677f","band0":"bc4f97d5ded0a7dbf1964976ff2e07056dfacb87fcb4e7e10bb092cacec360e4"}
LEAVES={"band_line":"09651305b5328280","flag_store":"b735903e238ca5a68280","flag_read":"3735903e034585a78280"}

def link(td,ref):
    td.mkdir()
    flags=["clang","--target=riscv32","-march=rv32imac","-mabi=ilp32","-Os","-ffreestanding","-Wall","-Wextra","-Werror","-fno-stack-protector","-fno-pic","-fno-builtin","-mno-relax","-msmall-data-limit=0"]
    names=["setters.S"] if ref else ["setters.S","routes.S","scalars.c"]
    with patch.object(prior,"FW",FW):
        for n in names:prior.sandbox(td,[*flags,*(["-DW30_REFERENCE"] if ref else []),"-c","/buffer/"+n,"-o",n+".o"])
        prior.sandbox(td,[*flags,"-nostdlib","--ld-path=/linker/ld.lld","-Wl,--no-relax,--no-undefined,--build-id=none,-z,max-page-size=4096,-T,/buffer/setters.ld",
                          *[n+".o" for n in names],"-o","scalars.elf"])
    f=td/"scalars.elf"
    with f.open("rb") as fp:
        e=ELFFile(fp);need((e.elfclass,e.little_endian,e["e_machine"],e["e_entry"])==(32,True,"EM_RISCV",PUBLIC["force"][0]),"Wrong linked target")
        sec={s.name:(s["sh_addr"],s.data()) for s in e.iter_sections() if s["sh_flags"]&2 and s["sh_size"]}
        sy={s.name:dict(pc=s["st_value"],bytes=s["st_size"]) for s in e.get_section_by_name(".symtab").iter_symbols() if s["st_info"]["type"]=="STT_FUNC" and s["st_size"]}
        need(set(sec)=={".sc_"+k for k in PUBLIC}|(set() if ref else {".sc_routes",".sc_text"}) and all(s["sh_flags"]==6 for s in e.iter_sections() if s.name in sec),"Unexpected sections")
        need(set(sy)=={"w30_"+k for k in PUBLIC}|(set() if ref else {"w30_"+k+"_route" for k in SITES}|{"w30_"+k for k in LEAVES}),"Different function set")
    return sec,sy,sha(f)

def validate(parent,candidate,stock,se,sy,manifest):
    raw,old=parent;code,data=candidate
    need(digest(raw)==PARENT and len(code)==len(raw) and len(old)==len(data),"Parent or image lengths differ")
    need(not prior.reservations(manifest,START,END-START) and not any(raw[START-BASE:END-BASE]),"Occupied reservation")
    jal=cold.image.jal;roots={}
    for key,(pc,n) in PUBLIC.items():
        name=".sc_"+key;b=raw[pc-BASE:pc-BASE+n];need(stock[name]==(pc,b) and digest(b)==NATIVE[key] and sy["w30_"+key]==dict(pc=pc,bytes=n),"Wrong stationary reference")
        roots[key]=bytearray(b)
    r,routes=se[".sc_routes"];s,leaves=se[".sc_text"]
    need(r==START and len(routes)==216 and s==r+216 and len(leaves)==28 and s+28<=END,"Unexpected reservation geometry")
    for k,hexbytes in LEAVES.items():
        v=sy["w30_"+k];body=bytes.fromhex(hexbytes);at=v["pc"]-s
        need(v["bytes"]==len(body) and at>=0 and leaves[at:at+len(body)]==body,"Unverified scalar C instructions")
    for k,(pc,leaf,reg) in SITES.items():
        key="band0" if k=="band" else "force";i=pc-PUBLIC[key][0];sym=sy["w30_"+k+"_route"];lo,n=sym["pc"],sym["bytes"]
        roots[key][i:i+4]=jal(pc,lo,0)
        move=b"" if reg is None else (0x00050013|(reg<<7)).to_bytes(4,"little")
        body=bytes.fromhex("130101ff232611002324a1002322b100")+jal(lo+16,sy["w30_"+leaf]["pc"],1)+move+bytes.fromhex("83254100032581008320c10013010101")+jal(lo+n-4,pc+4,0)
        need(len(body)==n and routes[lo-r:lo-r+n]==body,"Different register save, call or continuation")
    for k,b in roots.items():need(se[".sc_"+k]==(PUBLIC[k][0],bytes(b)),"Different in-place scalar code")
    cursor=0
    for addr,part in sorted(se.values()):
        i=addr-BASE;need(cursor<=i and raw[cursor:i]==code[cursor:i] and code[i:i+len(part)]==part,"Difference outside the scoped image");cursor=i+len(part)
    need(code[cursor:]==raw[cursor:],"Different image tail")
    off=cold.image.DESCRIPTOR_OFFSET+64
    need(old[:off]==data[:off] and old[off+32:]==data[off+32:] and old[off:off+32].hex()==digest(raw) and data[off:off+32].hex()==digest(code),"Unexpected DATA change")

def build(td):
    d=td/"parent";d.mkdir();prod,_,parent,b=prev.build(d);need(b==get(W29/"PAIR.json")["build"],"Parent rebuild changed")
    ref,ref_symbols,re=link(td/"orig",True);need((ref,ref_symbols,re)==link(td/"orig2",True),"Unstable reference")
    se,sy,elf=link(td/"one",False);need((se,sy,elf)==link(td/"two",False),"Unstable candidate")
    raw,old=parent;buf=bytearray(raw)
    for pc,part in ref.values():need(prod[0][pc-BASE:pc-BASE+len(part)]==part,"Different stationary shipping form")
    for pc,part in se.values():buf[pc-BASE:pc-BASE+len(part)]=part
    code=bytes(buf);prefix=old[:cold.image.DESCRIPTOR_OFFSET];data=prefix+cold.image.descriptor(code,prefix)
    f=cold.parent.i["RAW"]/"manifest.json";m=get(f);need(sha(f)==b["manifest"],"Different reservation map");validate(parent,(code,data),ref,se,sy,m)
    controls={**{k:x[0] for k,x in SITES.items()},**{k:x["pc"] for k,x in sy.items()},**{k+"-end":x["pc"]+x["bytes"]-2 for k,x in sy.items()},
              "original-diagnostic":0x840048f4,"prior-route":prev.START,"rx-order":0x8405402c,"untouched-gap":0x8400dcba,"island-tail":END-4}
    rejected=[]
    for name,pc in controls.items():
        bad=bytearray(code);bad[pc-BASE]^=4;v=bytes(bad)
        try:validate(parent,(v,prefix+cold.image.descriptor(v,prefix)),ref,se,sy,m)
        except ValueError:rejected.append(name)
        else:raise ValueError("Structural control accepted: "+name)
    lock=(ROOT/"firmware/source-lock.json").read_bytes()
    try:cold.parent.checker.selected_pair(code,data,"mt7996-native-cold-v3",lock,lock,b["source_lock"])
    except ValueError as ex:need(str(ex)=="Selected raw CODE/DATA pin mismatch","Incorrect shipping decision")
    else:raise ValueError("Experimental pair selected for production")
    rec=dict(parent=sha(W29/"PAIR.json"),parent_code=digest(raw),parent_data=digest(old),code=digest(code),data=digest(data),elf=elf,reference_elf=re,manifest=sha(f),source_lock=digest(lock),
             source={f.name:sha(f) for f in FW.iterdir() if f.is_file()},original=NATIVE,symbols=sy,sections={k:dict(pc=a,bytes=len(v),sha256=digest(v)) for k,(a,v) in se.items()},
             replacement_sites={k:dict(pc=v[0],resume=v[0]+4,leaf=v[1]) for k,v in SITES.items()},different_code_bytes=sum(x!=y for x,y in zip(raw,code,strict=True)),redigested_refusals=rejected)
    return prod,parent,(code,data),rec

def views():
    rows=get(HERE/"PAIR.json")["loader"]["rows"];out={}
    for side,r in (("selected",rows["parent"]),("parent",get(W29/"PAIR.json")["loader"]["rows"]["candidate"]),("child",rows["candidate"])):
        out[side]=tuple((CACHE/side/f).read_bytes() for f in ("CODE","DATA"))
        need(tuple(map(digest,out[side]))==(r["copied"],r["runtime_data"]),"Not the checked loader bytes")
    return out

if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");ap.add_argument("--export",action="store_true");a=ap.parse_args()
    with TemporaryDirectory(dir="/dev/shm") as t:
        td=Path(t);images,raw,rec=prev.prev.prev.pairs.publish(td,build,W29/"PAIR.json");f=HERE/"PAIR.json";s=json.dumps(rec,sort_keys=True,indent=2)+"\n"
        if a.write:f.write_text(s)
        else:need(f.read_text()==s,"Different pair")
        if a.export:
            CACHE.mkdir(mode=0o700,exist_ok=False)
            for name,pair in zip(("selected","parent","child"),images,strict=True):
                d=CACHE/name;d.mkdir()
                for k,v in zip(("CODE","DATA"),pair,strict=True):(d/k).write_bytes(v)
            for name,v in zip(("parent","child"),raw,strict=True):(CACHE/(name+".data")).write_bytes(v)
            for label,d in (("scalars","one"),("stock","orig")):(CACHE/(label+".elf")).write_bytes((td/d/"scalars.elf").read_bytes())
            views()
    print("W30 checked pair:",rec["build"]["code"])
