"""Run the real public secondary and regular producers on separate, well-formed CPU-owned queues."""
import argparse
from dataclasses import dataclass
import json
import struct
from types import SimpleNamespace
from unicorn import Uc,UC_ARCH_RISCV,UC_MODE_RISCV32,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
import secondary_pair as p
from secondary_pair import HERE,BASE,W26,sha,get,digest,need
import pool_reset as old
import return_run as w
from native_image import caller_bytes
from rv_access import store_at

N,R=old.N,old.R
A,CONS,PROD,TAB,COUNT=old.A,old.SCON,old.SPROD,old.STAB,w.GP+0x7e4
ST=w.STATS+0x18
REGULAR=p.w26.prev
WIDTH=struct.Struct("<H")
STOP=("status","table","total","stat","cursor","release")
CATEGORIES={"empty":(33,1,0),"middle":(16,7,257),"last":(N-1,5,N-1),"last-room":(N-2,N-1,N-2)}


@dataclass(frozen=True)
class Scene:
    hart:int
    placement:bool
    stats:bool
    category:str
    @property
    def fixture(self):return old.Scene(self.hart,self.placement,self.stats,not self.placement)
    @property
    def params(self):return CATEGORIES[self.category]


def seed(s,data):
    before=old.seed(s.fixture,data);m=w.Memory(before);slot,occupied,ticket=s.params
    need(0<=ticket<N and 0<=slot<N and 1<=occupied<N,"Not a fresh CPU-owned return fixture")
    consumer=(slot-occupied)%N;table=s.fixture.small;ids=set()
    # Only the arc before the producer is resident, including its held-back ID. Other initialized slots are stale.
    for i in range(occupied):
        id=(ticket+1+i)%N;ids.add(id);m.put(table+2*((consumer+i)%N),2,id)
    m.put(table+2*slot,2,(ticket+1)%N)
    need(len(ids)==occupied and ticket not in ids,"Returned ID already resident")
    for at,n,v in ((CONS,2,consumer),(PROD,2,slot),(COUNT,4,0xffffffff if s.placement else 41),
                   (ST,4,0xffffffff if s.placement else 19),(ST+4,4,0x4321),(ST+8,4,0x7654)):
        m.put(at,n,v)
    return m.frozen()


def secondary(o,s,*,expected_slot=None,held=None):
    req,status,release=w.ports(s.hart,o.r(A,4),True);o.w(req,4,(s.hart<<8)|0x40)
    need(o.r(status,4)==0x10000|(s.hart<<8),"Fixture needs a normal matching status")
    table=o.r(TAB,4);slot=o.r(PROD,2);total=o.r(COUNT,4);st=o.r(w.PTR,4)
    need(slot==(s.params[0] if expected_slot is None else expected_slot) and table==s.fixture.small,"Incorrect fixture on entry")
    o.w(table+2*slot,2,s.params[2] if held is None else held);o.w(COUNT,4,total+1)
    if st:o.bump(st+0x18)
    o.w(PROD,2,(slot+1)%N)
    need(o.r(A,4)==0x1d,"Secondary descriptor changed");o.w(release,4,s.hart<<8)


def caller(s,ops,series=None):
    blob=b""
    for i,op in enumerate(ops):
        n=series[i] if series is not None else s.params[2] if op=="S" else s.fixture.ticket
        pc=p.PUBLIC if op=="S" else REGULAR.PUBLIC;hi=(n+0x800)&0xfffff000
        blob+=struct.pack("<II",hi|(10<<7)|0x37,((n-hi)&0xfff)<<20|(10<<15)|(10<<7)|0x13)+caller_bytes(pc)[:8]
    return blob+struct.pack("<I",0x00100073)


def run_guest(image,before,s,ops,changed,lengths,stop,*,series=None,boundary=None):
    if series is not None:
        need(stop is None and len(series)==len(ops)<=128 and set(ops)=={"S"} and all(0<=x<N for x in series),"Unsupported CPU series")
    u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32);u.mem_map(BASE,(len(image)+4095)&~4095,w.RX);u.mem_write(BASE,image)
    for at,b in before.items():u.mem_map(at,len(b),w.RW);u.mem_write(at,b)
    u.mem_map(w.STACK,0x3000,w.RW);u.mem_write(w.STACK,b"\x69"*0x3000)
    prog=caller(s,ops,series);u.mem_map(w.CALLER,4096,w.RX);u.mem_write(w.CALLER,prog)
    for i in range(1,32):u.reg_write(w.X[i],0x45da0000+37*i)
    u.reg_write(w.X[2],w.SP);u.reg_write(w.X[3],w.GP)
    reg=lambda i:u.reg_read(w.X[i])&0xffffffff
    abi=lambda:[reg(i) for i in w.ABI]
    snapshot=lambda:{at:bytes(u.mem_read(at,len(b))) for at,b in before.items()}
    baseline=abi();stages=[];events=[];detail=[];marks=[];source=[];current=None;prev=None;halt=None;frame=None;ix=0;ids=0
    _,status,release=w.ports(s.hart,0x1d,True)
    cuts={s.fixture.small+2*s.params[0]:"table",COUNT:"total",ST:"stat",PROD:"cursor",release:"release"}
    def code(vm,pc,n,_):
        nonlocal prev,halt,current,ix,frame,ids
        incoming=prev;prev=None;current=pc;op=ops[ix];sec=op=="S"
        public,site,end=(p.PUBLIC,p.SITE,p.POP) if sec else (REGULAR.PUBLIC,REGULAR.SITE,REGULAR.POP)
        select,body,lock,id=(p.SELECT,p.BODY,A,s.params[2]) if sec else (REGULAR.SELECT,REGULAR.BODY,w.PUTLOCK,s.fixture.ticket)
        slot=s.params[0]
        if series is not None:id=series[ix];slot=(slot+ix)%N
        link=w.CALLER+16*(ix+1)
        if pc==link:
            need(incoming and incoming.ret and incoming.target==pc and reg(1)==pc and reg(10)==0 and abi()==baseline,"Did not return through native caller ABI")
            stages.append((len(events),snapshot() if boundary is None else boundary(vm,ix)));marks.append([op,"returned",pc,reg(1)]);ix+=1
            if ix==len(ops):vm.emu_stop();return
        if w.CALLER<=pc<w.CALLER+len(prog):
            word=int.from_bytes(prog[pc-w.CALLER:pc-w.CALLER+n],"little")
        else:
            need(public<=pc<end or REGULAR.ACQUIRE<=pc<0x8400655c or REGULAR.HARTID<=pc<REGULAR.HARTID+6 or
                 (not sec or changed) and select<=pc<body+lengths[op],"Unexpected path outside supported public return")
            word=int.from_bytes(image[pc-BASE:pc-BASE+n],"little")
        if pc==public:
            need(incoming and incoming.rd==1 and incoming.target==pc and reg(1)==link and abi()==baseline and reg(10)==id,"Wrong public caller or owned ID")
            marks.append([op,"public",pc,reg(1)])
        if pc==REGULAR.ACQUIRE:
            need(incoming and incoming.pc==site-4 and incoming.rd==1 and reg(1)==site and reg(10)==lock,"Wrong native acquire")
            frame=abi();marks.append([op,"acquire",pc,reg(1)])
        if pc==site:
            need(incoming and incoming.ret and incoming.target==site and reg(10)==0 and abi()==frame,"Not a completed normal acquisition")
            marks.append([op,"acquired",pc,reg(1)])
        if pc==select:
            need(incoming and incoming.rd==0 and reg(1)==site,"Wrong selection")
        if pc==body:
            need(incoming and incoming.pc==select+8 and incoming.rd==1 and reg(1)==select+12 and reg(10)==id,"Wrong compiled body invocation")
            source.append([op,body,reg(1)])
        if pc==select+12:
            need(incoming and incoming.ret and incoming.target==pc and abi()==frame,"C call clobbered preserved state")
            if sec:need(reg(10)==slot+1,"C did not return the pre-wrap index")
        if sec and pc==p.JOIN:
            need(reg(15)==slot+1 and (not changed or incoming and incoming.pc==p.SELECT+16 and incoming.rd==0),"Wrong native mask rejoin")
        if pc==REGULAR.RELEASE:
            need(incoming and incoming.pc==end-4 and incoming.rd==0 and reg(10)==lock and reg(1)==link and abi()==baseline,"Wrong original release tail")
            marks.append([op,"release",pc,reg(1)])
        if pc==REGULAR.HARTID:
            need(word==0xf1402573 and incoming and incoming.rd==1 and reg(1) in (0x840064c0,0x84006528),"Wrong hart identity call")
            ids+=1
            if s.hart:vm.reg_write(w.X[10],s.hart);vm.reg_write(w.PC,pc+4);return
        if stop:
            if stop=="status" and pc==0x840064f4:
                need(reg(14)==status and not any(e[:2]==["r",status] for e in events),"Status already delivered")
                halt=pc;vm.emu_stop();return
            access=store_at(word,reg)
            if access and cuts.get(access[0])==stop:
                halt=pc;vm.emu_stop();return
        prev=w.transfer(pc,word,n,reg)
    def mem(vm,kind,at,n,value,_):
        if w.STACK<=at<w.STACK+0x3000:
            need(reg(2)<=at and at+n<=w.SP,"Outside active stack");return
        need(any(b<=at and at+n<=b+len(buf) for b,buf in before.items()),"Unexpected guest memory access")
        mode="r" if kind==UC_MEM_READ else "w";val=int.from_bytes(vm.mem_read(at,n),"little") if mode=="r" else value&((1<<(8*n))-1)
        events.append([mode,at,n,val]);detail.append([current,mode,at,n,val])
    u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,mem);u.emu_start(w.CALLER,0,count=400*len(ops))
    need((stop and halt is not None and not stages) or (not stop and len(stages)==len(ops) and ids==2*len(ops)),"Guest did not reach requested boundary")
    return dict(events=events,detail=detail,marks=marks,source=source,after=snapshot(),stages=stages,halt=halt,program=digest(prog))


def compare(ims,s,ops="S",stop=None):
    need(ops in ("S","SR","RS") and (stop is None or ops=="S" and stop in STOP and (stop!="stat" or s.stats)),"Unsupported scenario")
    bef=seed(s,ims["parent"][1]);need(bef==seed(s,ims["child"][1]),"Initial state differs")
    exp=w.Oracle(bef);stages=[];lengths={"S":get(HERE/"PAIR.json")["build"]["sections"][".put_text"]["bytes"],
                                        "R":get(p.w26.W25/"PAIR.json")["build"]["sections"][".return_text"]["bytes"]}
    for op in ops:
        if op=="S":secondary(exp,s)
        else:exp.put(SimpleNamespace(put_hart=s.hart),s.fixture.ticket)
        stages.append((len(exp.events),exp.mem.frozen()))
    runs=[run_guest(ims[k][0],bef,s,ops,k=="child",lengths,stop) for k in ("parent","child")]
    a,b=runs;ev=b["events"];need(a["events"]==ev==exp.events[:len(ev)] and a["marks"]==b["marks"],"Divergent ordered accesses or public calls")
    if stop:
        partial=w.Memory(bef)
        for op,at,n,v in ev:
            if op=="w":partial.put(at,n,v)
        want=partial.frozen()
    else:
        need(ev==exp.events and a["stages"]==b["stages"]==stages,"A real stage did not match the independent model")
        need([x[0] for x in a["source"]]==[k for k in ops if k=="R"] and [x[0] for x in b["source"]]==list(ops),"Unexpected compiled entries")
        want=stages[-1][1]
        for x in runs:
            writes=[l for l in x["detail"] if l[1]=="w" and l[2]==PROD]
            need(len(writes)==1 and writes[0][0]==0x84004d6e and writes[0][3]==2,"Cursor not published by original SH")
    need(a["after"]==b["after"]==want,"Full regions or guards differ")
    return bef,a,b


def summary(bef,ab,s):
    a,b=ab;m=w.Memory(b["after"]);slot,occ,id=s.params;se=s.fixture.small;reg=s.fixture.regular
    hashes=lambda regions:{hex(k):digest(v) for k,v in regions.items()}
    return dict(hart=s.hart,placement=s.placement,statistics=s.stats,old_slot=slot,resident=occ,held_id=id,
                ordered=w.sha_events(b["events"]),events=b["events"],parent_source=a["source"],child_source=b["source"],marks=b["marks"],
                halts=[a["halt"],b["halt"]],program=b["program"],before=hashes(bef),after=hashes(b["after"]),
                returns=[dict(events=i,regions=hashes(st)) for i,st in b["stages"]],
                final_secondary=[m.read(PROD,2),m.read(COUNT,4),m.read(se+2*slot,2),m.read(ST,4)],
                final_regular=[m.read(w.PROD,2),m.read(w.COUNT,4),m.read(reg+2*s.fixture.old_regular,2),m.read(w.STATS+0x4c,4)])


def run(kind):
    ims=p.views();cases={}
    if kind=="return":
        todo=[(f"h{h}:{k}",Scene(h,bool(i%2),bool((h+i)%2),k),"S",None) for h in (0,1,2,3,4,7) for i,k in enumerate(CATEGORIES)]
    elif kind=="prefix":
        todo=[(f"h{h}:{stop}",Scene(h,bool(h),True,"last"),"S",stop) for h in (0,7) for stop in STOP]
    else:
        todo=[(f"h{h}:{s}:{ops}",Scene(h,bool(s),bool(s),"last" if s else "last-room"),ops,None) for h in (0,2,7) for s in (0,1) for ops in ("SR","RS")]
    for name,s,ops,stop in todo:
        bef,a,b=compare(ims,s,ops,stop);cases[name]=summary(bef,(a,b),s)
    if kind=="dual":
        for name,x in cases.items():
            if name.endswith("SR"):
                y=cases[name[:-2]+"RS"];need(x["before"]==y["before"] and x["after"]==y["after"] and x["returns"][0]!=y["returns"][0],
                                              "Disjoint producers did not compose in both orders")
    return dict(pair=sha(HERE/"PAIR.json"),kind=kind,capacity={"secondary":N,"regular":R},cases=cases,modeled_callees=[],
                physical=False,device_owned_ids=0,scope="Fully allocated, separate CPU-owned queues. Only the read-only mhartid input is modeled for nonzero harts.")


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("kind",choices=("return","prefix","dual"));ap.add_argument("--write",action="store_true");a=ap.parse_args()
    rec=run(a.kind);s=json.dumps(rec,sort_keys=True,indent=2)+"\n";out=HERE/(a.kind.upper()+".json")
    if a.write:out.write_text(s)
    else:need(out.read_text()==s,"Public return evidence changed")
    print(len(rec["cases"]),a.kind,"cases passed on both published firmware images")
