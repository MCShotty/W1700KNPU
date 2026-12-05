"""Attribute listing edges to copied instructions and observe two ordinary, pre-allocation caller prefixes."""
import argparse
import json
import re
from unicorn import Uc,UC_ARCH_RISCV,UC_MODE_RISCV32,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
import secondary_pair as p
from secondary_pair import ROOT,BASE,HERE,W26,need,get,sha,digest
import return_run as w
from native_image import caller_bytes

LISTING=ROOT/"research/checkpoints/2026-09-05-npu-reset/ghidra-current-rv32-concurrent-final/en7581_MT7996_npu_rv32.bin.txt"
RING=0x46700000
CALLER=0x46510000


def references():
    need(sha(LISTING)=="08b3cf7e1da9a7e2ce39a184bedb74e271397be4425707070764de5f86059a5e","Different stationary listing")
    out=[];owner=None
    for line in LISTING.read_text().splitlines():
        if line.startswith("FUNCTION "):owner=int(line.rsplit(":",1)[1],16)
        m=re.fullmatch(r"ram:([a-f0-9]+) (jal ra,|j )0x(84004d0e|84004d80)",line)
        if m:out.append(dict(owner=owner,pc=int(m[1],16),target=int(m[3],16),rd=int(m[2]=="jal ra,")))
    need([x["pc"] for x in out if x["target"]==p.POP]==list(p.CALLS),"Secondary pop listing moved")
    return out


def observe(image,entry,site,index):
    # Enter the enclosing public routine through a real guest call and stop at the callee's first instruction.
    u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32);u.mem_map(BASE,(len(image)+4095)&~4095,w.RX);u.mem_write(BASE,image)
    u.mem_map(w.STACK,0x3000,w.RW);u.mem_write(w.STACK,b"\x69"*0x3000)
    u.mem_map(RING,0x1000,w.RW);u.mem_write(RING+0x100,index.to_bytes(4,"little"))
    u.mem_map(CALLER,0x1000,w.RX);u.mem_write(CALLER,caller_bytes(entry))
    for i in range(1,32):u.reg_write(w.X[i],0xca120000+i)
    for i,v in ((2,w.SP),(3,w.GP),(10,0),(11,RING+0x100)):u.reg_write(w.X[i],v)
    pcs=[];reads=[];writes=[];entry_ra=None;arrived=None
    def hook(vm,pc,n,_):
        nonlocal entry_ra,arrived
        if pc==p.POP:
            need(pcs[-1]==site and vm.reg_read(w.X[1])==site+4 and vm.reg_read(w.X[8])==index,"Wrong executed caller or index")
            arrived=dict(public=p.POP,link=vm.reg_read(w.X[1]),sp_delta=vm.reg_read(w.X[2])-w.SP);vm.emu_stop();return
        need(pc in (CALLER,CALLER+4) or entry<=pc<=site,"Unexpected path before the pool call")
        if pc==entry:entry_ra=vm.reg_read(w.X[1]);need(entry_ra==CALLER+8,"Not a public caller invocation")
        pcs.append(pc)
    def mem(vm,kind,addr,n,value,_):
        if kind==UC_MEM_READ:reads.append([addr,n,int.from_bytes(vm.mem_read(addr,n),"little")])
        else:
            need(w.SP-16<=addr<addr+n<=w.SP,"Unexpected external write before public allocation");writes.append([addr-w.SP,n])
    u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,mem);u.emu_start(CALLER,0,count=20)
    need(arrived is not None and reads==[[RING+0x100,4,index]] and writes==[[-8,4],[-12,4],[-4,4]],"Unexpected allocator call prefix")
    return dict(entry=entry,source_link=entry_ra,site=site,site_word=image[site-BASE:site-BASE+4].hex(),
                caller_pcs=pcs[2:],index=index,index_read_width=4,stack_stores=writes,arrival=arrived,
                public_instructions_executed=0,issued_ids=0)


def run():
    ims=p.views();edges=references();manifest=get(p.cold.parent.i["RAW"]/"manifest.json");record=get(W26/"SECONDARY_HOOKS.json")
    for e in edges:
        pc=e["pc"];wrd=p.cold.image.jal(pc,e["target"],e["rd"]);e["word"]=wrd.hex()
        need(all(z[0][pc-BASE:pc-BASE+4]==wrd for z in ims.values()),"Listed direct transfer changed")
    hooks=[]
    for r in record["hooks"]:
        pc=r["site"];raw=bytes.fromhex(r["after"])
        m,=[h for h in manifest["hooks"] if h["symbol"]==r["symbol"] and int(str(h["site"]),0)==pc]
        need(m["after"]==r["after"] and all(z[0][pc-BASE:pc-BASE+len(raw)]==raw for z in ims.values()),"Selected hook differs")
        hooks.append(dict(pc=pc,span=len(raw),after=digest(raw),symbol=r["symbol"]))
    cases={}
    for entry,site in ((0x8400bd96,0x8400bda2),(0x8400bea8,0x8400beb4)):
        for index in (0,17,1023):
            rows=[observe(z[0],entry,site,index) for z in ims.values()]
            need(rows[0]==rows[1]==rows[2],"Public arrival differs");cases[f"{entry:08x}:{index}"]=rows[0]
    return dict(pair=sha(HERE/"PAIR.json"),listing=sha(LISTING),code={k:digest(v[0]) for k,v in ims.items()},
                edges=edges,existing_hooks=hooks,public_arrivals=cases,scope="Selected/W26/W27 public caller prefixes. No callee instruction executed, no inferred admission, completion or returned ID.",physical=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");a=ap.parse_args()
    rec=run();out=HERE/"CALLERS.json";s=json.dumps(rec,sort_keys=True,indent=2)+"\n"
    if a.write:out.write_text(s)
    else:need(out.read_text()==s,"Different caller evidence")
    print(len(rec["edges"]),"verified direct instruction edges;",len(rec["public_arrivals"]),"public caller prefixes per image")
