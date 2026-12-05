"""Assemble six complete fixed bootstrap wrappers; qualify their only new reads on a checked W28 descendant."""
import argparse
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent;W28=HERE.with_name("2026-12-05-npu-pool-setup");sys.path.insert(0,str(W28))
import setup_pair as prev
from setup_pair import ROOT,BASE,prior,cold,need,get,sha,digest
FW=ROOT/"firmware/npu/bootstrap-delivery";CACHE=prev.CACHE.with_name("w1700k-bootstrap-delivery-29")
PARENT="7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c"
START,END=0x8405c000,0x8405c800
# Operation, entry, extent, copied width, original call, native implementation.
SPEC={"band0":(18,0x8400ff88,20,1,0x8400ff90,0x8400dcc0),"txcheck":(32,0x8400fb84,48,4,0x8400fba6,0x8400e30e),
      "pkt":(8,0x8400febe,18,4,0x8400fec4,0x8400dbbe),"txpkt":(23,0x8400fb2e,18,4,0x8400fb34,0x8400e2bc),
      "ba":(7,0x8400feac,18,4,0x8400feb2,0x8400dc0e),"force":(12,0x8400ff0c,20,1,0x8400ff14,0x8400dace)}
NAMES={v[0]:k for k,v in SPEC.items()}
ORDER=tuple(v[0] for v in SPEC.values())
DIAG=0x840048f4


def link(d,ref):
    d.mkdir()
    flags=["clang","--target=riscv32","-march=rv32imac","-mabi=ilp32","-Os","-Wall","-Wextra","-Werror","-ffreestanding",
           "-fno-builtin","-fno-stack-protector","-fno-pic","-mno-relax","-msmall-data-limit=0"]
    names=["wrappers.S"] if ref else ["wrappers.S","routes.S","snapshot.c"]
    with patch.object(prior,"FW",FW):
        for n in names:prior.sandbox(d,[*flags,*(["-DW29_REFERENCE"] if ref else []),"-c","/buffer/"+n,"-o",n+".o"])
        prior.sandbox(d,[*flags,"-nostdlib","--ld-path=/linker/ld.lld","-Wl,--no-relax,--no-undefined,--build-id=none,-z,max-page-size=4096,-T,/buffer/callbacks.ld",
                         *[n+".o" for n in names],"-o","callbacks.elf"])
    f=d/"callbacks.elf";stationary={".cb_"+k for k in SPEC}
    with f.open("rb") as fp:
        e=ELFFile(fp);secs={s.name:(s["sh_addr"],s.data()) for s in e.iter_sections() if s["sh_flags"]&2 and s["sh_size"]}
        need((e.elfclass,e.little_endian,e["e_machine"],e["e_entry"])==(32,True,"EM_RISCV",SPEC["txcheck"][1]),"Wrong ELF")
        need(set(secs)==stationary|(set() if ref else {".cb_routes",".cb_text"}) and all(s["sh_flags"]==6 for s in e.iter_sections() if s.name in secs),"Wrong allocated sections")
        sy={s.name:dict(pc=s["st_value"],bytes=s["st_size"]) for s in e.get_section_by_name(".symtab").iter_symbols() if s["st_info"]["type"]=="STT_FUNC" and s["st_size"]}
        need(set(sy)=={"w29_"+k for k in SPEC}|(set() if ref else {"w29_"+k+"_route" for k in SPEC}|{"w29_read_word","w29_read_byte"}),"Unexpected function set")
        for k,(_,pc,n,*_) in SPEC.items():
            at,b=secs[".cb_"+k];need((at,len(b),sy["w29_"+k])==(pc,n,dict(pc=pc,bytes=n)),"Different stationary span")
    return secs,sy,sha(f)


def validate(raw,code,old,data,sec,sy,refs,man):
    b=get(W28/"PAIR.json")["build"];jal=cold.image.jal
    need(digest(raw)==PARENT==b["code"] and digest(old)==b["data"] and len(raw)==len(code) and len(old)==len(data),"Incorrect W28 generation")
    need(not prior.reservations(man,START,END-START) and not any(raw[START-BASE:END-BASE]),"Not a free reservation")
    a,routes=sec[".cb_routes"];t,text=sec[".cb_text"];need(a==START and a+len(routes)<=t<t+len(text)<=END,"Unexpected island geometry")
    for fname,encoding in (("word","08458280"),("byte","034585008280")):
        fn=sy["w29_read_"+fname];off=fn["pc"]-t
        need(text[off:off+fn["bytes"]]==bytes.fromhex(encoding),"C changed more than the single typed read and return")
    for k,(_,entry,size,width,call,impl) in SPEC.items():
        s=".cb_"+k;body=refs[s][1];lo=entry-BASE;need(raw[lo:lo+size]==body and body[call-entry:call-entry+4]==jal(call,impl,1),"Unmatched native wrapper")
        expected=bytearray(body);route=sy["w29_"+k+"_route"];rpc=route["pc"];end=rpc+route["bytes"]
        special=k=="txcheck"
        if special:
            # C.MV a0,s0 retains the snapshot across the diagnostic without performing a second load.
            expected[call-2-entry:call-entry]=bytes.fromhex("2285");expected[call-entry:call-entry+4]=jal(call,rpc,1)
            need(body[0x1c:0x20]==jal(0x8400fba0,DIAG,1),"Diagnostic or link changed")
        else:expected[:4]=jal(entry,rpc,0)
        need(sec[s]==(entry,bytes(expected)),"Nonlocal edit to "+s)
        leaf=sy["w29_read_"+("word" if width==4 else "byte")]["pc"];dst=impl if special else entry+4
        callsites=[pc for pc in range(rpc,end,4) if int.from_bytes(routes[pc-a:pc-a+4],"little")&0xfff==0xef]
        need(callsites==[rpc+8] and routes[rpc+8-a:rpc+12-a]==jal(rpc+8,leaf,1) and routes[end-a-4:end-a]==jal(end-4,dst,0),"Wrong reader or native continuation")
        keep=width==4 and not special
        middle=bytes.fromhex("8320c100")+(b"" if keep else bytes.fromhex("13010101"))
        need(routes[rpc-a:rpc-a+8]==bytes.fromhex("130101ff23261100") and routes[rpc-a+12:end-a-4]==middle,"Wrong stack/link preservation")
    end=0
    for pc,blob in sorted(sec.values()):
        lo=pc-BASE;need(end<=lo and code[end:lo]==raw[end:lo] and code[lo:lo+len(blob)]==blob,"Extra change in CODE")
        end=lo+len(blob)
    need(code[end:]==raw[end:],"Changed CODE tail")
    off=cold.image.DESCRIPTOR_OFFSET+64
    need(old[:off]==data[:off] and old[off+32:]==data[off+32:] and (old[off:off+32].hex(),data[off:off+32].hex())==(digest(raw),digest(code)),"Unapproved DATA change")


def build(td):
    d=td/"w28";d.mkdir();prod,_,parent,oldrec=prev.build(d);need(oldrec==get(W28/"PAIR.json")["build"],"W28 changed")
    rs,_,ref=link(td/"ref",True);rs2,_,ref2=link(td/"ref2",True);need((rs,ref)==(rs2,ref2),"Reference build changed")
    sec,sy,elf=link(td/"one",False);need((sec,sy,elf)==link(td/"two",False),"Candidate build changed")
    raw,old=parent;buf=bytearray(raw)
    for s,(pc,body) in rs.items():need(body==prod[0][pc-BASE:pc-BASE+len(body)],"Shipping wrapper differs")
    for pc,blob in sec.values():buf[pc-BASE:pc-BASE+len(blob)]=blob
    code=bytes(buf);prefix=old[:cold.image.DESCRIPTOR_OFFSET];data=prefix+cold.image.descriptor(code,prefix)
    mp=cold.parent.i["RAW"]/"manifest.json";man=get(mp);need(sha(mp)==oldrec["manifest"],"Manifest changed")
    validate(raw,code,old,data,sec,sy,rs,man)
    controls={**{k+"-entry":x[1] for k,x in SPEC.items()},**{k+"-call":x[4] for k,x in SPEC.items()},
              **{k+"-ret":x[4]+4 for k,x in SPEC.items()},"txcheck-diagnostic":0x8400fba0,"txcheck-local":0x8400fba4,
              "word-C":sy["w29_read_word"]["pc"],"byte-C":sy["w29_read_byte"]["pc"],"reservation-tail":END-4,
              "W28-setup":prev.START,"W27-return":prev.prev.BODY,"rx-order":0x8405402e,"wrapper-gap":0x8400fb80}
    rejected=[]
    for name,site in controls.items():
        invalid=bytearray(code);invalid[site-BASE]^=4;invalid=bytes(invalid)
        try:validate(raw,invalid,old,prefix+cold.image.descriptor(invalid,prefix),sec,sy,rs,man)
        except ValueError:rejected.append(name)
        else:raise ValueError("Accepted changed "+name)
    lock=(ROOT/"firmware/source-lock.json").read_bytes()
    try:cold.parent.checker.selected_pair(code,data,"mt7996-native-cold-v3",lock,lock,oldrec["source_lock"])
    except ValueError as ex:need(str(ex)=="Selected raw CODE/DATA pin mismatch","Unrelated production decision")
    else:raise ValueError("Experimental CODE selected for production")
    rec=dict(parent=sha(W28/"PAIR.json"),parent_code=digest(raw),parent_data=digest(old),code=digest(code),data=digest(data),elf=elf,reference_elf=ref,
             manifest=sha(mp),source_lock=digest(lock),source={f.name:sha(f) for f in FW.iterdir() if f.is_file()},symbols=sy,
             sections={k:dict(pc=a,bytes=len(v),sha256=digest(v)) for k,(a,v) in sec.items()},original={k:digest(v) for k,(_,v) in rs.items()},
             different_code_bytes=sum(a!=b for a,b in zip(raw,code,strict=True)),redigested_refusals=rejected)
    return prod,parent,(code,data),rec


def views():
    rows=get(HERE/"PAIR.json")["loader"]["rows"];pr=get(W28/"PAIR.json")["loader"]["rows"];ims={}
    for k,r in (("selected",rows["parent"]),("parent",pr["candidate"]),("child",rows["candidate"])):
        ims[k]=tuple((CACHE/k/n).read_bytes() for n in ("CODE","DATA"))
        need(tuple(map(digest,ims[k]))==(r["copied"],r["runtime_data"]),"Published bytes differ")
    return ims


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");ap.add_argument("--export",action="store_true");a=ap.parse_args()
    with TemporaryDirectory(dir="/dev/shm") as tmp:
        td=Path(tmp);ims,raw,r=prev.prev.pairs.publish(td,build,W28/"PAIR.json");out=HERE/"PAIR.json";s=json.dumps(r,sort_keys=True,indent=2)+"\n"
        if a.write:out.write_text(s)
        else:need(out.read_text()==s,"Different checked W29 pair")
        if a.export:
            CACHE.mkdir(mode=0o700,exist_ok=False)
            for k,im in zip(("selected","parent","child"),ims,strict=True):
                d=CACHE/k;d.mkdir()
                for n,v in zip(("CODE","DATA"),im,strict=True):(d/n).write_bytes(v)
            for k,v in zip(("parent","child"),raw,strict=True):(CACHE/(k+".data")).write_bytes(v)
            for label,d in (("callbacks","one"),("stock","ref")):(CACHE/(label+".elf")).write_bytes((td/d/"callbacks.elf").read_bytes())
            views()
    print("Published checked W29:",r["build"]["code"])
