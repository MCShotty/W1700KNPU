"""Fresh public two-lock reinitialization and optional following CPU-owned regular return on one guest."""
import argparse
from dataclasses import dataclass
from hashlib import sha256
import json
import struct
from types import SimpleNamespace
from unicorn import Uc,UC_ARCH_RISCV,UC_MODE_RISCV32,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from unicorn import riscv_const as rv
import pool_pair as p
from pool_pair import HERE,BASE,need,get,sha,digest
import return_run as w25
from native_image import caller_bytes
from loop_trace import LoopTrace,X,PC
from rv_access import store_at

RAM,GP,SEM,STACK,CALLER=w25.RAM,w25.GP,w25.SEM,w25.STACK,w25.CALLER
SP=w25.SP;A=RAM+0x1ba8;B=RAM+0x1b9c;SCON=RAM+0x1ba4;SPROD=GP+0x7d8;STAB=GP+0x7e0
N,R=0x4000,0x7000
ACCESS_STRUCT=struct.Struct("<BIBI");MASK=0xffffffff
STOPS=("status-A","status-B","table-first","table-middle","table-last","clear-consumer","clear-producer","release-A","release-B")


@dataclass(frozen=True)
class Scene:
    hart:int
    swapped:bool
    stats:bool
    last:bool
    @property
    def small(self):return (0x46280000 if self.swapped else 0x46240000)+0x100
    @property
    def regular(self):return (0x46240000 if self.swapped else 0x46280000)+0x100
    @property
    def old_regular(self):return R-1 if self.last else R-2
    @property
    def ticket(self):return R-1


def seed(s,live):
    need(0<=s.hart<8 and len(live)>=0x5000,"Incomplete ordinary fixture")
    data={RAM:live[:0x5000],SEM:bytes(0x1000),s.small-256:b"\xa5"*0x9000,s.regular-256:b"\x5a"*0xf000}
    m=w25.Memory(data)
    for a,n,v in ((A,4,0x1d),(B,4,0x1c),(A+4,4,0),(B+4,4,0),(STAB,4,s.small),(SCON,2,71),(SPROD,2,94),
                  (w25.PUTLOCK,4,0x14),(w25.POPLOCK,4,0x13),(w25.LIMIT,4,R),(w25.TAB,4,s.regular),(w25.COUNT,4,MASK),
                  (w25.PROD,2,s.old_regular),(w25.CONS,2,s.old_regular-4),(w25.PTR,4,w25.STATS if s.stats else 0),(w25.STATS+0x4c,4,MASK)):
        m.put(a,n,v)
    for i in range(N):m.put(s.small+2*i,2,(13*i+37)&(N-1))
    # Three readable IDs plus the held-back resident in this independent, pre-owned regular pool.
    for i in range(4):m.put(s.regular+2*(s.old_regular-4+i),2,i)
    for slot in (0x1d,0x1c,0x14):
        _,at,_=w25.ports(s.hart,slot,True);m.put(at,4,0x10000|(s.hart<<8))
    return m.frozen()


def oracle(s,before,stop=None,chain=False):
    o=w25.Oracle(before);h=s.hart
    for name,d in (("A",A),("B",B)):
        req,status,_=w25.ports(h,o.r(d,4),True);o.w(req,4,(h<<8)|0x40)
        if stop=="status-"+name:return o.events,o.mem.frozen(),None
        need(o.r(status,4)==(0x10000|(h<<8)),"Only ordinary matching lock status is supported")
    start=o.r(STAB,4);cuts={0:"table-first",N//2:"table-middle",N-1:"table-last"}
    for i in range(N):
        if stop is not None and cuts.get(i)==stop:return o.events,o.mem.frozen(),None
        o.w(start+2*i,2,i)
    for key,addr in (("clear-consumer",SCON),("clear-producer",SPROD)):
        if key==stop:return o.events,o.mem.frozen(),None
        o.w(addr,2,0)
    for name,d in (("A",A),("B",B)):
        _,_,release=w25.ports(h,o.r(d,4),True)
        if stop=="release-"+name:return o.events,o.mem.frozen(),None
        o.w(release,4,h<<8)
    boundary=o.mem.frozen()
    if chain:
        need(s.ticket not in (0,1,2,3) and 0<=s.ticket<R,"Regular ID not explicitly CPU-owned")
        o.put(SimpleNamespace(put_hart=h),s.ticket)
    return o.events,o.mem.frozen(),boundary


def run_image(image,s,before,child,symbols,stop=None,chain=False):
    need(not (chain and stop),"Partial fixture cannot hand off")
    vm=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32);vm.mem_map(BASE,(len(image)+4095)&~4095,w25.RX);vm.mem_write(BASE,image)
    for at,b in before.items():vm.mem_map(at,len(b),w25.RW);vm.mem_write(at,b)
    vm.mem_map(STACK,0x3000,w25.RW);vm.mem_write(STACK,b"\x69"*0x3000)
    caller=caller_bytes(p.RESET)
    end=CALLER+8
    if chain:
        hi=(s.ticket+0x800)&0xfffff000;lo=(s.ticket-hi)&0xfff
        caller=caller[:8]+struct.pack("<II",hi|(10<<7)|0x37,(lo<<20)|(10<<15)|(10<<7)|0x13)+caller_bytes(p.prev.PUBLIC)
        end=CALLER+24
    vm.mem_map(CALLER,4096,w25.RX);vm.mem_write(CALLER,caller)
    for i in range(1,32):vm.reg_write(X[i],0xac170000+19*i)
    for i,v in ((2,SP),(3,GP)):vm.reg_write(X[i],v)
    reg=lambda i:vm.reg_read(X[i])&MASK
    preserved=lambda:[reg(i) for i in w25.ABI]
    saved=preserved();events=[];marks=[];stages=[];state={"halt":None,"ret":None,"phase":"reset","status":None,"released":None}
    def add(t,fn,*,begin,end):return vm.hook_add(t,fn,begin=begin,end=end)
    # Before-store cutpoints are installed before the full-loop observer registers its first-write range.
    symbol=symbols["w26_index_fill"];stores=[p.LOOPS["reset"][0]]
    if child:
        at=symbol["pc"];hi=at+symbol["bytes"]
        while at<hi:
            word=int.from_bytes(image[at-BASE:at-BASE+4],"little")
            if word&0x707f==0x1023:stores.append(at)
            at+=4 if word&3==3 else 2
    def halt(pc):state["halt"]=pc;vm.emu_stop()
    def watched(u,pc,z,_):
        if state["phase"]!="reset" or stop is None:return
        if pc==0x840064f4 and stop=="status-"+state["status"]:halt(pc);return
        word=int.from_bytes(image[pc-BASE:pc-BASE+4],"little");address=store_at(word,reg)
        if not address:return
        addr,width=address
        cuts={s.small:"table-first",s.small+N:"table-middle",s.small+2*(N-1):"table-last",SCON:"clear-consumer",SPROD:"clear-producer"}
        if pc==0x84006554:
            if stop=="release-"+state["released"]:halt(pc)
        elif cuts.get(addr)==stop and width==2:halt(pc)
    if stop:
        for at in set(stores+[0x840064f4,0x84004e5a,0x84004e5e,0x84006554]):
            add(UC_HOOK_CODE,watched,begin=at,end=at)
    trace=LoopTrace(vm,add,symbols,child,("reset",),lambda:state["phase"]=="reset")
    def snapshot():return {a:bytes(vm.mem_read(a,len(b))) for a,b in before.items()}
    def enter(u,pc,n,_):
        phase=state["phase"]
        if pc==p.RESET:
            need(reg(1)==CALLER+8 and preserved()==saved,"Not the genuine public reset caller");marks.append(["reset",pc,reg(1)])
        elif pc==p.prev.ACQUIRE:
            idx=len([k for k in marks if k[0].startswith("acquire-")]);name=("A","B")[idx] if phase=="reset" and idx<2 else "put"
            want={"A":(A,0x84004e2c),"B":(B,0x84004e38),"put":(w25.PUTLOCK,p.prev.SITE)}[name]
            need((reg(10),reg(1))==want,"Wrong true acquire argument/link")
            marks.append(["acquire-"+name,pc,reg(1)]);state["status"]=name
        elif pc in (0x84004e2c,0x84004e38):
            need(reg(10)==0 and reg(1)==pc,"Reset progressed without ordinary completed acquire")
            marks.append(["acquired-"+state["status"],pc,reg(1)])
        elif pc==p.prev.RELEASE:
            name="put" if phase=="put" else "A" if reg(10)==A else "B"
            want={"A":(A,0x84004e66),"B":(B,CALLER+8),"put":(w25.PUTLOCK,CALLER+24)}[name]
            need((reg(10),reg(1))==want and (name=="A" or preserved()==saved),"Wrong release/return ownership")
            marks.append(["release-"+name,pc,reg(1)]);state["released"]=name
        elif pc==p.prev.HARTID:
            need(image[pc-BASE:pc-BASE+4]==bytes.fromhex("732540f1"),"Different hart identity leaf")
            if s.hart:vm.reg_write(X[10],s.hart);vm.reg_write(PC,pc+4)
        elif pc==CALLER+8:
            need(preserved()==saved and reg(1)==pc and reg(10)==0,"Reset did not return to public caller")
            stages.append(snapshot());marks.append(["reset-return",pc,reg(10)])
            if chain:state["phase"]="put"
            else:state["ret"]=reg(10);vm.emu_stop()
        elif pc==p.prev.PUBLIC:
            need(chain and phase=="put" and reg(1)==end and reg(10)==s.ticket and preserved()==saved,"Wrong W25 put public entry")
            marks.append(["put",pc,reg(1)])
        elif chain and pc==end:
            need(preserved()==saved and reg(1)==end and reg(10)==0,"Put did not return to same owner");marks.append(["put-return",pc,reg(10)])
            state["ret"]=reg(10);vm.emu_stop()
    for at in {p.RESET,p.prev.ACQUIRE,0x84004e2c,0x84004e38,p.prev.RELEASE,p.prev.HARTID,CALLER+8,p.prev.PUBLIC,end}:
        add(UC_HOOK_CODE,enter,begin=at,end=at)
    def mem(vm,op,addr,n,val,_):
        read=op==UC_MEM_READ
        events.append(["r" if read else "w",addr,n,int.from_bytes(vm.mem_read(addr,n),"little") if read else val&((1<<(8*n))-1)])
    for at,b in before.items():add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,mem,begin=at,end=at+len(b)-1)
    vm.emu_start(CALLER,0,count=350000)
    need((stop is not None and state["halt"] is not None or stop is None and state["ret"]==0),"Did not reach normal or passive boundary: "+str((stop,hex(vm.reg_read(PC)))))
    return dict(events=events,after=snapshot(),stages=stages,marks=marks,ret=state["ret"],halt=state["halt"],source=trace.sources,loops=trace.rows)


def compare(images,s,symbols,stop=None,chain=False):
    before=seed(s,images["parent"][1]);need(before==seed(s,images["child"][1]),"Initial fixture state differs")
    expected,final,boundary=oracle(s,before,stop,chain)
    a,b=(run_image(images[k][0],s,before,k=="child",symbols,stop,chain) for k in ("parent","child"))
    need(a["events"]==b["events"]==expected and a["after"]==b["after"]==final,"Ordered access or complete memory mismatch: "+str(stop))
    need(a["marks"]==b["marks"] and a["stages"]==b["stages"]==([boundary] if boundary is not None else []),"Public calls, lock returns or same-owner boundary changed")
    if stop is None:
        need(a["source"]==[] and [row["loop"] for row in b["source"]]==["reset"],"No actual C reset call")
        need(a["loops"]["reset"]["ordered"]==b["loops"]["reset"]["ordered"] and b["loops"]["reset"]["all_registers_matched"],
             "Native/source halfword fill mismatch")
    return a,b,before


def describe(a,b,before,s):
    ev=b["events"];mem=w25.Memory(b["after"]);orig=w25.Memory(before)
    h=sha256()
    for op,addr,n,value in ev:h.update(ACCESS_STRUCT.pack(op=="w",addr,n,value))
    w=[e for e in ev if e[0]=="w"]
    return dict(events=len(ev),ordered=h.hexdigest(),marks=b["marks"],parent_pc=a["halt"],child_pc=b["halt"],sources=b["source"],returned=b["ret"],
                index_stores=sum(s.small<=x[1]<s.small+2*N for x in w),secondary_cursor=[mem.read(SCON,2),mem.read(SPROD,2)],
                regular_cursor=[mem.read(w25.CONS,2),mem.read(w25.PROD,2)],regular_total=mem.read(w25.COUNT,4),
                regular_table_unchanged=b["after"][s.regular-256]==before[s.regular-256],held_id=s.ticket,old_producer=orig.read(w25.PROD,2),
                status_reads=[sum(op=="r" and at==w25.ports(s.hart,slot,True)[1] for op,at,_,_ in ev) for slot in (0x1d,0x1c)],
                ranges={hex(k):digest(v) for k,v in b["after"].items()})


def run(kind):
    imgs=p.views();sy=get(HERE/"PAIR.json")["build"]["symbols"];out={}
    if kind=="prefix":
        for h in (0,7):
            s=Scene(h,h!=0,True,True)
            for cut in STOPS:
                a,b,before=compare(imgs,s,sy,cut);out[f"h{h}:{cut}"]=describe(a,b,before,s)
    else:
        for h in (0,2,7):
            for swapped,stats,last in ((False,False,True),(True,True,False)):
                s=Scene(h,swapped,stats,last);a,b,before=compare(imgs,s,sy,chain=kind=="handoff")
                row=describe(a,b,before,s)
                if kind=="handoff":
                    mid=b["stages"][0];m=w25.Memory(b["after"])
                    need(mid[s.regular-256]==before[s.regular-256] and mid[s.small-256]==b["after"][s.small-256] and
                         m.read(s.regular+2*s.old_regular,2)==s.ticket and m.read(w25.PROD,2)==(s.old_regular+1)%R and
                         m.read(w25.COUNT,4)==0,"Proper return did not use the distinct 0x7000 table")
                    row["same_guest"]=True;row["mid_state"]={hex(k):digest(v) for k,v in mid.items()}
                out[f"h{h}:{int(swapped)}"]=row
    return dict(pair=sha(HERE/"PAIR.json"),kind=kind,secondary_entries=N,regular_fixture_limit=R,cases=out,physical=False,device_owned_ids=0,
                modeled_callees=[],scope="Synthetic pre-use pools only. Native lock calls execute; only nonzero mhartid reads are modeled. No active pool reinitialization or external drain claim.")


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("kind",choices=("reset","prefix","handoff"));ap.add_argument("--write",action="store_true");a=ap.parse_args()
    r=run(a.kind);s=json.dumps(r,sort_keys=True,indent=2)+"\n";out=HERE/(a.kind.upper()+".json")
    if a.write:out.write_text(s)
    else:need(out.read_text()==s,"Different fresh pool replay")
    print(len(r["cases"]),a.kind,"paired pre-use pool histories")
