"""Build W25 from source, replace only four loop starts, and verify publication by the real Linux loader."""
import argparse
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent
W25=HERE.with_name("2026-12-05-npu-id-return");sys.path.insert(0,str(W25))
import return_pair as prev
from return_pair import BASE,ROOT,cold,prior,pairs,get,need,sha,digest
FW=ROOT/"firmware/npu/pool-init";CACHE=prev.CACHE.with_name("w1700k-pool-init-26")
PARENT="f1ea9aed72bee4f767030946a6c186f931f7e63993d513aff55117c226d150a1"
START,END=0x84059000,0x84059800
INIT,RESET,GETTER,DELAY=0x84004e76,0x84004e1c,0x84005200,0x8400420a
# Hook instruction, rejoin, native first instruction, size in halfwords.
LOOPS={"reset":(0x84004e42,0x84004e4e,"2310f700",0x4000),"small":(0x84004ed2,0x84004ede,"2310f500",0x4000),
       "regular":(0x84004ef6,0x84004f02,"2310f500",0x7000),"zero":(0x84004f1e,0x84004f28,"23900700",0x7000)}
GETTERS={0x84004ec8:0x8a,0x84004eec:0x12,0x84004f2a:0x1d}


def link(where):
    where.mkdir()
    flags=["clang","--target=riscv32","-march=rv32imac","-mabi=ilp32","-Os","-Wall","-Wextra","-Werror",
           "-ffreestanding","-fno-stack-protector","-fno-builtin","-fno-pic","-mno-relax","-msmall-data-limit=0"]
    with patch.object(prior,"FW",FW):
        for n in ("fill.c","routes.S"):
            prior.sandbox(where,[*flags,"-c","/buffer/"+n,"-o",n+".o"])
        prior.sandbox(where,[*flags,"-nostdlib","--ld-path=/linker/ld.lld","-Wl,--no-relax,--no-undefined,--build-id=none,-T,/buffer/pool.ld",
                             "routes.S.o","fill.c.o","-o","pool.elf"])
    file=where/"pool.elf"
    with file.open("rb") as fd:
        e=ELFFile(fd);sections={s.name:s for s in e.iter_sections() if s["sh_flags"]&2 and s["sh_size"]}
        need((e.elfclass,e["e_machine"],e.little_endian,e["e_entry"])==(32,"EM_RISCV",True,LOOPS["small"][0]) and
             set(sections)=={".pool_routes",".pool_text",*(".hook_"+k for k in LOOPS)} and all(s["sh_flags"]==6 for s in sections.values()),
             "Unexpected linked executable ranges")
        st=e.get_section_by_name(".symtab");symbols={}
        for n in [*("w26_"+k+"_route" for k in LOOPS),"w26_index_fill","w26_zero_fill"]:
            s,=st.get_symbol_by_name(n);symbols[n]=dict(pc=s["st_value"],bytes=s["st_size"])
            need(s["st_info"]["type"]=="STT_FUNC" and START<=s["st_value"]<s["st_value"]+s["st_size"]<=END,"Unbounded pool function")
        return {k:(s["sh_addr"],s.data()) for k,s in sections.items()},symbols,sha(file)


def validate(raw,new,old,data,secs,symbols,m):
    parent=get(W25/"PAIR.json")["build"]
    need((digest(raw),digest(old))==(PARENT,parent["data"]) and parent["code"]==PARENT and len(raw)==len(new) and len(old)==len(data),
         "Wrong W25 raw pair")
    need(not prior.reservations(m,START,END-START) and raw[START-BASE:END-BASE]==bytes(END-START),"New service range occupied")
    jal=cold.image.jal
    for k,(site,join,original,_) in LOOPS.items():
        at,target=secs[".hook_"+k];sym=symbols["w26_"+k+"_route"];pc=sym["pc"];end=pc+sym["bytes"]
        need(at==site and raw[at-BASE:at-BASE+4].hex()==original and target==jal(site,pc,0),"Wrong original store or new no-link dispatch")
        addr,buf=secs[".pool_routes"];off=pc-addr
        need(0<=off and end<=addr+len(buf) and buf[off+sym["bytes"]-4:off+sym["bytes"]]==jal(end-4,join,0),"Wrong loop continuation")
        c=symbols["w26_zero_fill" if k=="zero" else "w26_index_fill"]["pc"]
        calls=[a for a in range(pc,end,4) if int.from_bytes(buf[a-addr:a-addr+4],"little")&0xfff==0xef]
        need(len(calls)==1 and buf[calls[0]-addr:calls[0]-addr+4]==jal(calls[0],c,1),"Wrong linked fill call")
    need(secs[".pool_routes"][0]==START and START+len(secs[".pool_routes"][1])<=secs[".pool_text"][0] and
         secs[".pool_text"][0]+len(secs[".pool_text"][1])<=END,"Service sections overlap")
    last=0
    for pc,blob in sorted(secs.values()):
        i=pc-BASE;need(last<=i and raw[last:i]==new[last:i] and new[i:i+len(blob)]==blob,"CODE differs outside approved fragments")
        last=i+len(blob)
    need(raw[last:]==new[last:],"Unexpected trailing CODE change")
    d=cold.image.DESCRIPTOR_OFFSET+64
    need(old[:d]==data[:d] and old[d+32:]==data[d+32:] and (old[d:d+32].hex(),data[d:d+32].hex())==(digest(raw),digest(new)),
         "Unexpected raw DATA change")


def build(td):
    pd=td/"w25";pd.mkdir();prod,_,parent,old_record=prev.build(pd)
    need(old_record==get(W25/"PAIR.json")["build"],"W25 predecessor failed full rebuild")
    secs,syms,elf=link(td/"one");need((secs,syms,elf)==link(td/"two"),"Pool ELF is not reproducible")
    raw,old=parent;buf=bytearray(raw)
    for at,blob in secs.values():
        i=at-BASE;buf[i:i+len(blob)]=blob
    code=bytes(buf);prefix=old[:cold.image.DESCRIPTOR_OFFSET];data=prefix+cold.image.descriptor(code,prefix)
    mp=cold.parent.i["RAW"]/"manifest.json";need(sha(mp)==old_record["manifest"],"Manifest changed");m=get(mp)
    validate(raw,code,old,data,secs,syms,m)
    controls={**{k+"_hook":v[0] for k,v in LOOPS.items()},**{k+"_resume":v[1] for k,v in LOOPS.items()},
              "first-getter":0x84004ec8,"second-getter":0x84004eec,"third-getter":0x84004f2a,"wait":0x84004f12,
              "acquire-first":0x84004e28,"acquire-second":0x84004e34,"release-first":0x84004e62,"release-tail":0x84004e72,
              "return-W25":prev.SITE,"rx-fence":0x8405402e,"window":START,"outside":END,"second-pair":0x84004d80,
              "index-c":syms["w26_index_fill"]["pc"],"zero-c":syms["w26_zero_fill"]["pc"]}
    rejected=[]
    for label,at in controls.items():
        bad=bytearray(code);bad[at-BASE]^=4;bad=bytes(bad)
        try:validate(raw,bad,old,prefix+cold.image.descriptor(bad,prefix),secs,syms,m)
        except ValueError:rejected.append(label)
        else:raise ValueError("Accepted rehashed invalid change: "+label)
    lock=(ROOT/"firmware/source-lock.json").read_bytes()
    try:cold.parent.checker.selected_pair(code,data,"mt7996-native-cold-v3",lock,lock,old_record["source_lock"])
    except ValueError as e:need(str(e)=="Selected raw CODE/DATA pin mismatch","Unexpected selection rejection")
    else:raise ValueError("Experimental pool service selected for production")
    record=dict(parent=sha(W25/"PAIR.json"),parent_code=digest(raw),parent_data=digest(old),code=digest(code),data=digest(data),elf=elf,
                source_lock=digest(lock),manifest=sha(mp),source={f.name:sha(f) for f in FW.iterdir() if f.is_file()},
                sections={k:dict(pc=at,bytes=len(blob),sha256=digest(blob)) for k,(at,blob) in secs.items()},symbols=syms,
                loops={k:dict(site=v[0],join=v[1],halfwords=v[3],old_word=v[2]) for k,v in LOOPS.items()},
                different_code_bytes=sum(x!=y for x,y in zip(raw,code)),redigested_refusals=rejected)
    return prod,parent,(code,data),record


def views(cache=CACHE):
    r=get(HERE/"PAIR.json")["loader"]["rows"];prev_row=get(W25/"PAIR.json")["loader"]["rows"]["candidate"];out={}
    for k,row in (("selected",r["parent"]),("parent",prev_row),("child",r["candidate"])):
        pair=tuple((cache/k/s).read_bytes() for s in ("CODE","DATA"))
        need(tuple(map(digest,pair))==(row["copied"],row["runtime_data"]),"Wrong loader publication: "+k);out[k]=pair
    return out


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");ap.add_argument("--export",type=Path);a=ap.parse_args()
    with TemporaryDirectory(dir="/dev/shm") as tmp:
        td=Path(tmp);ims,raw,r=pairs.publish(td,build,W25/"PAIR.json");s=json.dumps(r,sort_keys=True,indent=2)+"\n";dst=HERE/"PAIR.json"
        if a.write:dst.write_text(s)
        else:need(s==dst.read_text(),"Pool pair changed")
        if a.export:
            a.export.mkdir(mode=0o700,exist_ok=False)
            for k,pair in zip(("selected","parent","child"),ims,strict=True):
                f=a.export/k;f.mkdir()
                for n,blob in zip(("CODE","DATA"),pair,strict=True):(f/n).write_bytes(blob)
            for k,blob in zip(("parent","child"),raw,strict=True):(a.export/(k+".data")).write_bytes(blob)
            (a.export/"pool.elf").write_bytes((td/"one/pool.elf").read_bytes());views(a.export)
    print("Matched W26 pool initializer pair",r["build"]["code"])
