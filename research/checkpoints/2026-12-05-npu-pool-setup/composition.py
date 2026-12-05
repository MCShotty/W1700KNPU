"""One real guest: set up previously unused descriptors, then return two separately CPU-held IDs."""
import argparse
import json
from types import SimpleNamespace
from unicorn import Uc,UC_ARCH_RISCV,UC_MODE_RISCV32,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
import setup_pair as p
from setup_pair import BASE,HERE,get,need,digest,sha
import secondary_run as sim
import return_run as w
from native_image import caller_bytes


def fixture(s,live):
    m=w.Memory(sim.seed(s,live))
    # Fresh idle records, not a live reinitialization. Neither pool has ever acquired a descriptor here.
    for i,(at,value) in enumerate(p.DESC):m.put(at,4,0 if i%2==0 else 0x60000000+i)
    return m.frozen()


def run_guest(image,before,s,ops,child,sy):
    cpu=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32);cpu.mem_map(BASE,(len(image)+4095)&~4095,w.RX);cpu.mem_write(BASE,image)
    for a,b in before.items():cpu.mem_map(a,len(b),w.RW);cpu.mem_write(a,b)
    cpu.mem_map(w.STACK,0x3000,w.RW);cpu.mem_write(w.STACK,b"\x69"*0x3000)
    program=caller_bytes(p.LEAF)[:8]+sim.caller(s,ops);base=w.CALLER
    cpu.mem_map(base,4096,w.RX);cpu.mem_write(base,program)
    for i in range(1,32):cpu.reg_write(w.X[i],0x70610000+23*i)
    cpu.reg_write(w.X[2],w.SP);cpu.reg_write(w.X[3],w.GP)
    read=lambda i:cpu.reg_read(w.X[i])&0xffffffff
    abi=lambda:[read(i) for i in w.ABI]
    preserved=abi();events=[];stages=[];transfers=[];sources=[];prev=None;last=None;identity=0;completed=0
    order="D"+ops;links=[base+8,base+24,base+40];sec=p.prev;reg=p.w26.prev;prt=sy["w28_stand_route"];df=sy["w28_descriptors"]
    plen=get(p.W27/"PAIR.json")["build"]["sections"][".put_text"]["bytes"];rlen=get(p.w26.W25/"PAIR.json")["build"]["sections"][".return_text"]["bytes"]
    def mark(vm,pc,n,_):
        nonlocal completed,last,prev,identity
        incoming=prev;prev=None;last=pc;op=order[completed];link=links[completed]
        if pc==link:
            need(incoming and incoming.ret and incoming.target==pc and read(1)==pc and abi()==preserved,"Not an actual return to the same caller")
            if op!="D":need(read(10)==0,"Unexpected producer result")
            stages.append((len(events),{a:bytes(vm.mem_read(a,len(b))) for a,b in before.items()}));transfers.append([op,"return",pc,read(1)])
            completed+=1
            if completed==len(order):vm.emu_stop();return
        if base<=pc<base+len(program):word=int.from_bytes(program[pc-base:pc-base+n],"little")
        else:
            valid=(op=="D" and (p.LEAF<=pc<p.LEAF+66 or child and any(v["pc"]<=pc<v["pc"]+v["bytes"] for v in (prt,df))) or
                   op=="S" and (sec.PUBLIC<=pc<sec.POP or sec.SELECT<=pc<sec.BODY+plen) or
                   op=="R" and (reg.PUBLIC<=pc<reg.POP or reg.SELECT<=pc<reg.BODY+rlen) or
                   op!="D" and (reg.ACQUIRE<=pc<0x8400655c or reg.HARTID<=pc<reg.HARTID+6))
            need(valid,"Unexpected control flow outside the three CPU calls");word=int.from_bytes(image[pc-BASE:pc-BASE+n],"little")
        target={"D":p.LEAF,"R":reg.PUBLIC,"S":sec.PUBLIC}[op]
        if pc==target:
            need(incoming and incoming.rd==1 and incoming.target==pc and read(1)==link and abi()==preserved,"Wrong public entry")
            if op!="D":need(read(10)==(s.params[2] if op=="S" else s.fixture.ticket),"Not the correct held ID")
            transfers.append([op,"entry",pc,read(1)])
        if pc in (df["pc"],sec.BODY,reg.BODY):
            need(incoming and incoming.rd==1 and read(1)==incoming.fallthrough,"Not a real source invocation");sources.append([op,pc,read(1)])
        if pc in (reg.ACQUIRE,reg.RELEASE):
            site=sec.SITE if op=="S" else reg.SITE;lock=sim.A if op=="S" else w.PUTLOCK
            need(read(10)==lock and read(1)==(site if pc==reg.ACQUIRE else link),"Wrong derived descriptor or native link")
            transfers.append([op,"acquire" if pc==reg.ACQUIRE else "release",pc,read(1)])
        if pc in (sec.SITE,reg.SITE):need(read(10)==0 and incoming and incoming.ret,"Not a normally completed acquire")
        if pc==reg.HARTID:
            need(word==0xf1402573 and read(1) in (0x840064c0,0x84006528),"Wrong read-only hart identity");identity+=1
            if s.hart:vm.reg_write(w.X[10],s.hart);vm.reg_write(w.PC,pc+4);return
        prev=w.transfer(pc,word,n,read)
    def mem(vm,access,a,n,val,_):
        if w.STACK<=a<w.STACK+0x3000:
            need(read(2)<=a and a+n<=w.SP,"Stack write outside the active frame");return
        need(any(lo<=a<a+n<=lo+len(buf) for lo,buf in before.items()),"Unexpected memory region")
        rd=access==UC_MEM_READ;v=int.from_bytes(vm.mem_read(a,n),"little") if rd else val&((1<<(8*n))-1)
        events.append(["r" if rd else "w",a,n,v])
    cpu.hook_add(UC_HOOK_CODE,mark);cpu.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,mem);cpu.emu_start(base,0,count=1100)
    need(completed==3 and len(stages)==3 and identity==4,"Incomplete continuous invocation")
    return dict(events=events,stages=stages,public=transfers,sources=sources,program=digest(program))


def run():
    imgs=p.views();sy=get(HERE/"PAIR.json")["build"]["symbols"];cases={}
    hashes=lambda vals:{hex(a):digest(b) for a,b in vals.items()}
    for h in (0,2,7):
        for high in (False,True):
            s=sim.Scene(h,high,high,"last" if high else "last-room");before=fixture(s,imgs["parent"][1])
            need(before==fixture(s,imgs["child"][1]),"Loaded initial state differs")
            for order in ("SR","RS"):
                o=w.Oracle(before);stages=[]
                for op in "D"+order:
                    if op=="D":
                        for a,v in p.DESC:o.w(a,4,v)
                    elif op=="S":sim.secondary(o,s)
                    else:o.put(SimpleNamespace(put_hart=h),s.fixture.ticket)
                    stages.append((len(o.events),o.mem.frozen()))
                a,b=(run_guest(imgs[k][0],before,s,order,k=="child",sy) for k in ("parent","child"))
                need(a["events"]==b["events"]==o.events and a["stages"]==b["stages"]==stages and a["public"]==b["public"],"Different external effects or intermediate state")
                need([v[0] for v in a["sources"]]==list(order) and [v[0] for v in b["sources"]]==list("D"+order),"Missing actual C invocation")
                cases[f"h{h}:{int(high)}:{order}"]=dict(program=a["program"],before=hashes(before),actual_stages=[dict(events=i,ram=hashes(v)) for i,v in a["stages"]],
                    sources=dict(parent=a["sources"],child=b["sources"]),public=a["public"],events=a["events"],secondary_id=s.params[2],regular_id=s.fixture.ticket)
    for k,v in cases.items():
        if k.endswith("SR"):
            alt=cases[k[:-2]+"RS"]
            need(v["before"]==alt["before"] and v["actual_stages"][0]==alt["actual_stages"][0] and v["actual_stages"][1]!=alt["actual_stages"][1] and
                 v["actual_stages"][2]==alt["actual_stages"][2],"Disjoint return ordering was not preserved")
    return dict(pair=sha(HERE/"PAIR.json"),cases=cases,physical=False,device_owned_ids=0,interstage_host_writes=False,
                scope="One guest per fresh unused setup and two CPU-held public returns. Nonzero hart identity is modeled; no hardware arbitration or device origin.")


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");a=ap.parse_args();r=run()
    s=json.dumps(r,sort_keys=True,indent=2)+"\n";f=HERE/"COMPOSE.json"
    if a.write:f.write_text(s)
    else:need(s==f.read_text(),"Continuity evidence changed")
    print("12 setup/secondary/regular three-call histories verified for both images")
