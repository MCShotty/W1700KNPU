"""Build original, W27, and W28 stationary functions from source and publish the researched pair."""
import argparse
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent
W27=HERE.with_name("2026-12-05-npu-secondary-return");sys.path.insert(0,str(W27))
import secondary_pair as prev
from secondary_pair import ROOT,BASE,need,get,digest,sha
w26=prev.w26;W26=prev.W26;cold=prev.cold;prior=prev.prior
FW=ROOT/"firmware/npu/pool-setup";CACHE=prev.CACHE.with_name("w1700k-pool-setup-28")
LEAF,INIT,START,END=0x84004ccc,0x84004e76,0x8405b000,0x8405b800
PARENT="6114c8d663a9a7269f5bbbb4b0b4ab2b8bba568954669105448c647bf3041f71"
PATHS={"stand":(LEAF,0x84004d0c,"descriptors"),"boot":(0x84004e78,0x84004ec6,"descriptors"),
       "small_ptr":(0x84004eca,0x84004ece,"pointer"),"small_clear":(0x84004ee4,0x84004eec,"clear_small"),
       "regular_ptr":(0x84004eee,0x84004ef2,"pointer"),"finish":(0x84004f34,0x84004f44,"finish")}
STATIONARY={".setup_leaf":(LEAF,66),".setup_builder":(INIT,212)}
DESC=((0x3e901b9c,28),(0x3e901ba0,0),(0x3e901ba8,29),(0x3e901bac,0),(0x3e901bb8,19),(0x3e901bbc,0),(0x3e901bc4,20),(0x3e901bc8,0))


def link(dest,mode):
    dest.mkdir();need(mode in ("stock","parent","child"),"Bad build mode")
    flags=["clang","--target=riscv32","-march=rv32imac","-mabi=ilp32","-Os","-Wall","-Wextra","-Werror",
           "-ffreestanding","-fno-stack-protector","-fno-builtin","-fno-pic","-mno-relax","-msmall-data-limit=0"]
    units=["stationary.S"]+(["routes.S","setup.c"] if mode=="child" else [])
    with patch.object(prior,"FW",FW):
        for n in units:
            define=[] if mode=="child" else ["-DW28_"+mode.upper()]
            prior.sandbox(dest,[*flags,*define,"-I/startup","-c","/buffer/"+n,"-o",n+".o"])
        prior.sandbox(dest,[*flags,"-nostdlib","--ld-path=/linker/ld.lld","-Wl,--no-relax,--no-undefined,--build-id=none,-z,max-page-size=4096,-T,/buffer/setup.ld",
                            *[n+".o" for n in units],"-o","setup.elf"])
    f=dest/"setup.elf"
    with f.open("rb") as fd:
        e=ELFFile(fd);sec={s.name:(s["sh_addr"],s.data()) for s in e.iter_sections() if s["sh_flags"]&2 and s["sh_size"]}
        need((e.elfclass,e.little_endian,e["e_machine"],e["e_entry"])==(32,True,"EM_RISCV",INIT) and
             set(sec)==set(STATIONARY)|({".setup_routes",".setup_text"} if mode=="child" else set()),"Unexpected executable image layout")
        for s in e.iter_sections():
            if s.name in sec:need(s["sh_flags"]==6,"Non-RX setup fragment")
        for k,(at,n) in STATIONARY.items():need((sec[k][0],len(sec[k][1]))==(at,n),"Incorrect native extent")
        fs={s.name:dict(pc=s["st_value"],bytes=s["st_size"]) for s in e.get_section_by_name(".symtab").iter_symbols() if s["st_info"]["type"]=="STT_FUNC" and s["st_size"]}
        names={"w28_standalone","w28_builder"}
        if mode=="child":names.update("w28_"+k+"_route" for k in PATHS);names.update("w28_"+name for _,_,name in PATHS.values())
        need(set(fs)==names,"Unexpected linked functions")
        return sec,fs,sha(f)


def validate(raw,new,old,data,sec,sy,manifest,refs):
    b=get(W27/"PAIR.json")["build"]
    need(digest(raw)==b["code"]==PARENT and digest(old)==b["data"] and len(raw)==len(new) and len(old)==len(data),"Not the pinned W27 raw input")
    need(not prior.reservations(manifest,START,END-START) and not any(raw[START-BASE:END-BASE]),"Occupied setup reservation")
    src=refs["parent"][0];native=refs["stock"][0];jal=cold.image.jal
    for name,(at,n) in STATIONARY.items():
        lo=at-BASE;body=src[name][1];need(body==raw[lo:lo+n],"Stationary source does not recreate the entire W27 function")
        child=bytearray(body);expected_parent=bytearray(native[name][1])
        for k,(site,_,_,_) in w26.LOOPS.items():
            if at<=site<at+n:
                route=get(W26/"PAIR.json")["build"]["symbols"]["w26_"+k+"_route"]["pc"]
                expected_parent[site-at:site-at+4]=jal(site,route,0)
        need(body==expected_parent,"Unexpected original-to-W27 transition")
        for k,(site,join,fn) in PATHS.items():
            if at<=site<at+n:
                pc=sy["w28_"+k+"_route"]["pc"];child[site-at:site-at+4]=jal(site,pc,0)
                a,buf=sec[".setup_routes"];end=pc+sy["w28_"+k+"_route"]["bytes"]
                need(buf[end-a-4:end-a]==jal(end-4,join,0),"Incorrect rejoin "+k)
                calls=[pos for pos in range(pc,end,4) if int.from_bytes(buf[pos-a:pos-a+4],"little")&0xfff==0xef]
                need(len(calls)==1 and buf[calls[0]-a:calls[0]-a+4]==jal(calls[0],sy["w28_"+fn]["pc"],1),"Incorrect source call "+k)
        need(sec[name]==(at,bytes(child)),"Unauthorized replacement in stationary function")
    a,v=sec[".setup_routes"];t,c=sec[".setup_text"];need(a==START and a+len(v)<=t<t+len(c)<=END,"Island exceeds reserved range")
    last=0
    for at,bits in sorted(sec.values()):
        i=at-BASE;need(last<=i and raw[last:i]==new[last:i] and new[i:i+len(bits)]==bits,"Unreviewed CODE delta")
        last=i+len(bits)
    need(raw[last:]==new[last:],"Changes beyond ELF regions")
    off=cold.image.DESCRIPTOR_OFFSET+64
    need(old[:off]==data[:off] and old[off+32:]==data[off+32:] and (old[off:off+32].hex(),data[off:off+32].hex())==(digest(raw),digest(new)),"Unexpected raw DATA change")


def build(td):
    d=td/"w27";d.mkdir();prod,_,parent,info=prev.build(d)
    need(info==get(W27/"PAIR.json")["build"],"W27 did not rebuild")
    refs={}
    for mode in ("stock","parent","child"):
        label="one" if mode=="child" else mode
        x=link(td/label,mode);need(x==link(td/(label+"-repeat"),mode),"Nonreproducible "+mode)
        refs[mode]=x
    raw,old=parent;sec,sy,elf=refs["child"]
    for k,(at,n) in STATIONARY.items():
        need(prod[0][at-BASE:at-BASE+n]==refs["stock"][0][k][1],"Original assembly differs from selected native span")
    buf=bytearray(raw)
    for at,v in sec.values():buf[at-BASE:at-BASE+len(v)]=v
    new=bytes(buf);prefix=old[:cold.image.DESCRIPTOR_OFFSET];data=prefix+cold.image.descriptor(new,prefix)
    mp=cold.parent.i["RAW"]/"manifest.json";manifest=get(mp);need(sha(mp)==info["manifest"],"Manifest drift")
    validate(raw,new,old,data,sec,sy,manifest,refs)
    bad={**{k:s for k,(s,_,_) in PATHS.items()},**{k+"-resume":j for k,(_,j,_) in PATHS.items()},**{f"getter-{s:x}":s for s in w26.GETTERS},
         **{k+"-c":sy["w28_"+k]["pc"] for k in ("descriptors","pointer","clear_small","finish")},"wait":0x84004f12,"gap":prev.PUBLIC,
         "secondary-redirect":prev.POP,"regular-fill":0x84004ef6,"rx-fence":0x8405402e,"past":END-4,"previous-return":prev.BODY}
    refused=[]
    for reason,at in bad.items():
        v=bytearray(new);v[at-BASE]^=4;v=bytes(v)
        try:validate(raw,v,old,prefix+cold.image.descriptor(v,prefix),sec,sy,manifest,refs)
        except ValueError:refused.append(reason)
        else:raise ValueError("Accepted uncontrolled change: "+reason)
    lock=(ROOT/"firmware/source-lock.json").read_bytes()
    try:cold.parent.checker.selected_pair(new,data,"mt7996-native-cold-v3",lock,lock,info["source_lock"])
    except ValueError as exc:need(str(exc)=="Selected raw CODE/DATA pin mismatch","Unrelated production selection error")
    else:raise ValueError("Experimental pair selected")
    record=dict(parent=sha(W27/"PAIR.json"),parent_code=digest(raw),parent_data=digest(old),code=digest(new),data=digest(data),elf=elf,
                source_lock=digest(lock),manifest=sha(mp),sources={f.name:sha(f) for f in FW.iterdir() if f.is_file()},header=sha(prior.previous.FW/"w19.h"),
                different_code_bytes=sum(a!=b for a,b in zip(raw,new,strict=True)),sections={k:dict(pc=pc,bytes=len(v),sha256=digest(v)) for k,(pc,v) in sec.items()},
                symbols=sy,paths={k:dict(site=s,join=j,callee="w28_"+fn) for k,(s,j,fn) in PATHS.items()},redigested_refusals=refused,
                stationary={mode:dict(elf=refs[mode][2],bodies={k:digest(refs[mode][0][k][1]) for k in STATIONARY}) for mode in refs})
    return prod,parent,(new,data),record


def views():
    r=get(HERE/"PAIR.json");rows=r["loader"]["rows"];previous=get(W27/"PAIR.json")["loader"]["rows"]
    out={}
    for k,row in (("selected",rows["parent"]),("parent",previous["candidate"]),("child",rows["candidate"])):
        im=tuple((CACHE/k/n).read_bytes() for n in ("CODE","DATA"));need(tuple(map(digest,im))==(row["copied"],row["runtime_data"]),"Copied image changed");out[k]=im
    return out


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");ap.add_argument("--export",action="store_true");a=ap.parse_args()
    with TemporaryDirectory(dir="/dev/shm") as tmp:
        td=Path(tmp);ims,raw,r=prev.pairs.publish(td,build,W27/"PAIR.json");s=json.dumps(r,sort_keys=True,indent=2)+"\n";dst=HERE/"PAIR.json"
        if a.write:dst.write_text(s)
        else:need(dst.read_text()==s,"Different setup pair")
        if a.export:
            CACHE.mkdir(mode=0o700,exist_ok=False)
            for k,im in zip(("selected","parent","child"),ims,strict=True):
                d=CACHE/k;d.mkdir()
                for n,v in zip(("CODE","DATA"),im,strict=True):(d/n).write_bytes(v)
            for k,v in zip(("parent","child"),raw,strict=True):(CACHE/(k+".data")).write_bytes(v)
            for name,sub in (("setup","one"),("stock-reference","stock"),("parent-reference","parent")):
                (CACHE/(name+".elf")).write_bytes((td/sub/"setup.elf").read_bytes())
            views()
    print("Published checked W28:",r["build"]["code"])
