"""Normal public calls to the independent descriptor leaf on never-used synthetic SRAM."""
import argparse
import json
import struct
from unicorn import Uc,UC_ARCH_RISCV,UC_MODE_RISCV32,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
import setup_pair as p
from setup_pair import HERE,BASE,need,get,sha,digest
import return_run as w
from native_image import caller_bytes
from rv_access import store_at

RAM,SIZE=0x3e900000,0x3000
NATIVE=(0x84004cde,0x84004ce0,0x84004cee,0x84004cf0,0x84004cfe,0x84004d00,0x84004d06,0x84004d08)
PLANS=((1,"dirty",1),(4,"mixed",1),(11,"equal",2),(23,"dirty",2))


def seed(index,mode):
    buf=bytearray(((17*i+31*index)&255) for i in range(SIZE))
    for n,(a,x) in enumerate(p.DESC):
        if mode=="equal" or mode=="mixed" and n%2==0:struct.pack_into("<I",buf,a-RAM,x)
    return bytes(buf)


def execute(code,child,ii,mode,calls,stop):
    bits=seed(ii,mode);u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32);u.mem_map(BASE,(len(code)+4095)&~4095,w.RX);u.mem_write(BASE,code)
    u.mem_map(RAM,len(bits),w.RW);u.mem_write(RAM,bits)
    u.mem_map(w.STACK,0x3000,w.RW);u.mem_write(w.STACK,b"\x69"*0x3000)
    start=w.CALLER+(ii%4)*0x20;program=caller_bytes(p.LEAF)[:8]*calls+struct.pack("<I",0x00100073)
    u.mem_map(w.CALLER,4096,w.RX);u.mem_write(start,program)
    for i in range(1,32):u.reg_write(w.X[i],(0x8012a53d*(i+1)+0x10031*ii)&0xffffffff)
    u.reg_write(w.X[2],w.SP-16*(ii%4));u.reg_write(w.X[3],w.GP+16*(ii%3))
    reg=lambda i:u.reg_read(w.X[i])&0xffffffff
    regs=lambda:[reg(i) for i in range(32)]
    top=reg(2);entries=[];joins=[];returns=[];seen=[];src=[];min_sp=top;halt=None;last=None;pc_now=None
    sy=get(HERE/"PAIR.json")["build"]["symbols"];rt=sy["w28_stand_route"];fn=sy["w28_descriptors"]
    def expected(entry):
        z=entry.copy();z[11:16]=[28,29,19,20,0x3e901bc4];return z
    def hook(vm,pc,n,_):
        nonlocal min_sp,halt,last,pc_now
        pc_now=pc;incoming=last;last=None;min_sp=min(min_sp,reg(2))
        if pc==start+8*(len(returns)+1) and len(returns)<len(entries):
            need(incoming and incoming.ret and incoming.target==pc and regs()==expected(entries[-1]),"Did not return through the full original register contract")
            returns.append(dict(link=pc,registers=regs(),ram=digest(bytes(vm.mem_read(RAM,SIZE))),stores=len(seen)))
            if len(returns)==calls:vm.emu_stop();return
        if start<=pc<start+len(program):word=int.from_bytes(program[pc-start:pc-start+n],"little")
        else:
            need(p.LEAF<=pc<p.LEAF+66 or child and (rt["pc"]<=pc<rt["pc"]+rt["bytes"] or fn["pc"]<=pc<fn["pc"]+fn["bytes"]),"Unexpected execution outside the standalone setup")
            word=int.from_bytes(code[pc-BASE:pc-BASE+n],"little")
        if pc==p.LEAF:
            need(incoming and incoming.rd==1 and incoming.target==pc and reg(1)==start+8*(len(entries)+1),"Not a genuine public call")
            entries.append(regs())
        if pc==rt["pc"]:
            need(child and incoming and incoming.pc==p.LEAF and incoming.rd==0,"Bad standalone route")
        if pc==fn["pc"]:
            need(child and incoming and incoming.rd==1 and incoming.target==pc and reg(1)==incoming.fallthrough and
                 rt["pc"]<=incoming.pc<rt["pc"]+rt["bytes"] and reg(2)%16==0,"Missing linked source call")
            src.append([pc,reg(1)])
        if pc==p.PATHS["stand"][1]:
            need(regs()==expected(entries[-1]),"Full register mismatch at native ret");joins.append(regs())
        address=store_at(word,reg)
        if stop is not None and address and any(address[0]==a for a,_ in p.DESC) and len(seen)==stop:
            halt=[pc,address[0],address[1]];vm.emu_stop();return
        last=w.transfer(pc,word,n,reg)
    def access(vm,kind,a,n,value,_):
        if w.STACK<=a<w.STACK+0x3000:
            need(reg(2)<=a<a+n<=top,"Observed out-of-frame access");return
        need(kind!=UC_MEM_READ and RAM<=a<a+n<=RAM+SIZE,"Non-stack read or unrelated region")
        j=len(seen)%8;want=p.DESC[j];need((a,n,value&0xffffffff)==(want[0],4,want[1]),"Unordered descriptor publication")
        need(fn["pc"]<=pc_now<fn["pc"]+fn["bytes"] if child else pc_now==NATIVE[j],"Wrong actual store instruction")
        seen.append([pc_now,a,n,value&0xffffffff])
    u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.emu_start(start,0,count=500*calls)
    after=bytes(u.mem_read(RAM,SIZE));want=bytearray(bits)
    for _,a,n,v in seen:struct.pack_into("<I",want,a-RAM,v)
    need(after==want and ((stop is not None and halt and len(seen)==stop and not returns) or
         (stop is None and len(entries)==len(joins)==len(returns)==calls and len(seen)==8*calls)),"Incomplete or unrelated memory changes")
    return dict(before=digest(bits),after=digest(after),events=seen,entries=entries,joins=joins,returns=returns,source=src,
                halt=halt,stack_depth=top-min_sp,program=digest(program),words=[struct.unpack_from("<I",after,a-RAM)[0] for a,_ in p.DESC])


def run():
    ims=p.views();cases={};prefix={}
    for ii,mode,n in PLANS:
        key=f"{ii}:{mode}:{n}";rows={side:execute(ims[side][0],side=="child",ii,mode,n,None) for side in ("parent","child")}
        x,y=rows.values()
        for k in ("before","after","entries","joins","returns","program","words"):need(x[k]==y[k],"Public leaf mismatch: "+k)
        need(not x["source"] and len(y["source"])==n and [z[1:] for z in x["events"]]==[z[1:] for z in y["events"]],"Source or ordered effects differ")
        cases[key]=rows
        if mode=="dirty" and n==1 or mode=="mixed":
            for cut in range(8):
                part={side:execute(ims[side][0],side=="child",ii,mode,n,cut) for side in rows}
                for side,v in part.items():
                    full=rows[side];need(v["before"]==full["before"] and v["program"]==full["program"] and v["events"]==full["events"][:cut] and
                                         v["halt"]==full["events"][cut][:3],"Not a measured strict prefix")
                need(part["parent"]["after"]==part["child"]["after"],"Different prefix memory")
                prefix[key+"/"+str(cut)]={side:{k:v[k] for k in ("before","after","halt","events","words","program")} for side,v in part.items()}
    return dict(pair=sha(HERE/"PAIR.json"),standalone=p.LEAF,cases=cases,prefixes=prefix,physical=False,modeled_callees=[],
                scope="Only ordinary guest callers of an unused SRAM descriptor table; no hardware or lock acquisition.")


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");a=ap.parse_args();r=run();s=json.dumps(r,sort_keys=True,indent=2)+"\n"
    out=HERE/"LEAF.json"
    if a.write:out.write_text(s)
    else:need(out.read_text()==s,"Leaf evidence changed")
    print("6 public leaf returns per image and 16 passive prefixes verified")
