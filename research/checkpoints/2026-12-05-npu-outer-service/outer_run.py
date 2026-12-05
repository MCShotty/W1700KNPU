"""Differential of the two checked loader images from a normal call to the unchanged public ABI."""
import argparse
from collections import Counter
from dataclasses import dataclass
import json
import sys

import outer_pair as p
from outer_pair import BASE,BODY,DISPATCH,HERE,PUBLIC,W23,digest,get,need,sha

sys.path.insert(0,str(W23/"workers/02-receive-service"))
import native_fixture as f
import native_image as ins
import native_rx as n

FORWARD,PUBLISH,DIAG=p.EXT["w23_band_forward"],p.EXT["w23_band_publish"],p.EXT["native_empty_diag"]
HELPERS={n.POP:("pop",0,0x84004ccc),FORWARD:("forward",5,FORWARD+514),
         PUBLISH:("publish",2,PUBLISH+48),DIAG:("empty-delay",1,0x8400bae6)}


@dataclass(frozen=True)
class Case:
    fixture: f.Schedule
    budget: int
    pattern: tuple = ()
    diag_flag: int = 0


def scenes():
    out={k:Case(s,s.budget) for k,s in f.SCENES.items()}
    def add(name,r,b,start,bstart,ready,budget,free,pattern=(),diag=0):
        out[name]=Case(f.Schedule(r,b,start,bstart,ready,max(1,budget),free),budget,tuple(pattern),diag)
    add("mixed-eight",0,1,1021,1021,8,8,12,(1,0,0,1,1,0,1,0))
    add("mixed-two-groups-tail",1,0,1019,509,20,19,22,(1,0,1))
    add("mixed-refusal-eighth",1,0,1020,510,10,11,7,(0,1))
    add("mixed-refusal-after-batch",0,1,1017,1020,12,12,8,(1,0))
    add("zero-empty",0,0,0,4,0,0,5)
    add("zero-over-cap",1,1,985,990,131,0,145,(0,1))
    add("unsigned-high-cap",0,0,995,499,131,0xffffffff,145,(1,0,0))
    add("boundary-127",1,1,1004,1021,131,127,141)
    add("boundary-128",0,1,996,1020,131,128,140)
    add("boundary-129",1,0,995,508,131,129,145)
    add("delay-empty",0,0,7,11,0,8,8,diag=1)
    add("delay-after-tail",1,1,1022,1021,3,8,8,(0,1),1)
    add("delay-after-eight",0,1,1019,1020,8,9,9,(1,0),1)
    add("diag-non-one",1,0,11,9,0,3,8,diag=2)
    return out


class Runtime(n.Machine):
    def __init__(self,image,integrated,case,initial,body_size):
        super().__init__(image,None,case.fixture,initial)
        self.vm.reg_write(n.X[11],case.budget)
        self.intg=integrated
        self.lo,self.hi=(BODY,BODY+body_size) if integrated else (PUBLIC,n.RX_END)
        self.flow=[];self.delay_stores=[];self.profile=Counter();self.submitted=[]
        self.seen_calls=[]

    def code(self,vm,pc,size,_):
        self.pc=pc;incoming,self.previous=self.previous,None
        if self.csr_resume:
            ins.need(pc==n.POP+4 and self.reg(12)==f.HART,"Wrong modeled mhartid read")
            self.csr_resume=False
        if pc==ins.CALLER+8:
            ins.need(self.outer_call and self.active is None,"Unexpected public continuation")
            self.returned_from(incoming,self.lo,self.hi,self.outer_call,self.saved,"outer")
            self.result=self.reg(10);self.emit("outer-return",self.result);vm.emu_stop();return
        if ins.CALLER<=pc<ins.CALLER+8:
            ins.need(pc==ins.CALLER+4*self.caller_steps and size==4 and self.outer_call is None,"Wrong ordinary caller")
            self.caller_steps+=1;src=self.caller[pc-ins.CALLER:pc-ins.CALLER+size];role="caller"
        else:
            src=self.parent[pc-BASE:pc-BASE+size]
            ins.need(len(src)==size and size in (2,4),"Not an instruction in the loader publication")
            if self.outer_call is None:
                ins.need(pc==PUBLIC and self.caller_steps==2,"Caller did not enter public RX")
                self.outer_call=self.link_from(incoming,PUBLIC);self.flow.append(pc)
                self.emit("outer-entry",self.reg(10),self.reg(11))
            if self.intg and (pc==DISPATCH or pc==BODY):
                ins.need(incoming is not None and incoming.rd==0 and incoming.target==pc and self.reg(1)==self.outer_call.fallthrough,
                         "Wrong selector route or outer return address")
                self.flow.append(pc)
            if self.active and pc==self.active[3].fallthrough:
                name,lo,hi,link,saved=self.active
                self.returned_from(incoming,lo,hi,link,saved,name)
                extra=(self.value(self.band_ptr,1),) if lo==FORWARD else ()
                self.emit("return",name,self.reg(10),*extra)
                self.active=None
            if pc in HELPERS:
                ins.need(self.active is None,"Unexpected nested helper")
                name,arity,hi=HELPERS[pc];link=self.link_from(incoming,pc);abi=self.abi()
                ins.need(self.lo<=link.pc<link.fallthrough<self.hi and n.STACK_FLOOR<=abi[0]<f.SP and abi[0]%16==0,
                         "Helper called with an invalid outer link or ABI frame")
                args=tuple(self.reg(10+i) for i in range(arity))
                if pc==FORWARD:
                    ptr=args[-1];ins.need(abi[0]<=ptr<f.SP and self.band_ptr in (None,ptr),"Not the caller-owned band byte")
                    self.band_ptr=ptr;args=(*args[:4],"band_out",self.value(ptr,1))
                if pc==PUBLISH:self.submitted.append(args)
                self.active=(name,pc,hi,link,abi);self.emit("call",name,*args)
                self.seen_calls.append((name,link.pc,pc,link.fallthrough))
            if self.active:
                role,lo,hi,_,_=self.active;ins.need(lo<=pc<hi,"Execution outside real helper: "+role)
            elif self.intg and (pc==PUBLIC or DISPATCH<=pc<BODY):
                ins.need(pc in (PUBLIC,DISPATCH,DISPATCH+4,DISPATCH+8),"Unsupported route in normal fixture");role="selector"
            else:
                ins.need(self.lo<=pc and pc+size<=self.hi,"Outside ordinary outer service")
                role="outer"
        self.profile[role,size]+=1
        word=int.from_bytes(src,"little")
        if pc==n.POP:
            ins.need(size==4 and word==0xf1402673,"Different mhartid instruction")
            self.emit("model","mhartid",f.HART);vm.reg_write(n.X[12],f.HART);vm.reg_write(n.PC,pc+4);self.csr_resume=True;return
        if size==4:
            ins.need(word&0x7f!=0x73,"Unexpected privileged instruction in service")
            if word&0x7f==0x0f:self.emit("barrier",word)
        self.previous=ins.transfer(pc,word,size,self.reg)

    def memory(self,vm,op,a,size,value,_):
        reading=op==n.UC_MEM_READ;key=a
        if f.STACK<=a<f.STACK+f.STACK_BYTES:
            sp=self.reg(2);ins.need(self.outer_call and n.STACK_FLOOR<=sp<=a and a+size<=f.SP,"Out-of-frame stack access")
            if not self.active:return
            role,lo,_,_,saved=self.active
            if a+size<=saved[0]:
                if role=="empty-delay" and not reading:
                    ins.need(self.pc==0x8400badc and a==sp+12 and size==4,"Different empty-helper store")
                    self.delay_stores.append(value&ins.U32)
                return
            ins.need(lo==FORWARD and a==self.band_ptr and size==1,"Helper wrote/read outside authorized out byte")
            key="band_out"
        else:
            where=f.region_at(a,size)
            if where:
                if where[0] in f.REGISTER_REGIONS:
                    ins.need(("r" if reading else "w",a,size) in f.REGISTER_ACCESSES,"Unexpected fixture-register access")
            else:ins.need(reading and BASE<=a and a+size<=BASE+len(self.parent),"Unexpected external access")
        self.emit("r" if reading else "w",key,size,self.value(a,size) if reading else value&((1<<(8*size))-1))


def setup(case):
    s=case.fixture;m=f.Fixture(f.fixture(s));m.put(f.RAM+0x4640,case.diag_flag)
    if case.pattern:
        for k in range(s.ready):
            a=f.slot(s.ring,(s.start+k)%1024)+16
            m.put(a,(m.read(a)&~(1<<25))|(case.pattern[k%len(case.pattern)]<<25))
    return m.freeze()


def case_run(images,case,legacy,body_size,extra=None):
    s=case.fixture;initial=setup(case)
    a,b=(Runtime(images[k][0],k=="child",case,initial,body_size).run() for k in ("parent","child"))
    need(not a.error and not b.error,"CPU did not return: "+str((a.error,b.error)))
    need((a.flow,b.flow)==([PUBLIC],[PUBLIC,DISPATCH,BODY]),"Unexpected public entry or selector")
    left=[e for e,pc in a.events];right=[e for e,pc in b.events]
    need(left==right and a.final==b.final and a.result==b.result,"Ordered external effects, memory or return differ: "+str(n.event_delta(a.events,b.events)))
    if legacy:
        writes,state=f.oracle(s,initial)
        need([e for e in left if e[0] not in ("r","barrier")]==writes and a.final==state,"Different from independent store and whole-memory oracle")
    limit=min(case.budget,128) if case.budget else 1<<32
    accepted=min(limit,s.ready,s.free);refused=int(s.free==accepted<min(limit,s.ready));consumed=accepted+refused
    actual_bands=[(case.pattern[i%len(case.pattern)] if case.pattern else s.band) for i in range(accepted)]
    cursors=[s.band_start if i==s.band else 29 for i in (0,1)];initial_cursor=cursors[:]
    expected=[];indices=[];batch=0;credited=0;current=0
    for i in range(consumed):
        batch+=1
        if i<accepted:
            current=actual_bands[i];cursors[current]=(cursors[current]+1)&f.BAND_MASK[current];credited+=1
        if batch==8 or i+1==consumed:
            indices.append((f.RXREG+16*s.ring,(s.start+i)%1024))
            if batch==8 or credited:
                expected.append((current,credited));indices.append((f.PORT[current]+8,cursors[current]))
            batch=credited=0
    port_writes=[(e[1],e[3]) for e in left if e[0]=="w" and e[1] in (f.RXREG,f.RXREG+16,f.PORT[0]+8,f.PORT[1]+8)]
    after=f.Fixture(a.final)
    need(a.result==int(bool(consumed)) and a.submitted==b.submitted==expected and port_writes==indices and
         [after.read(addr,2) for addr in f.BAND_CUR]==cursors and after.read(f.RX_CUR+4*s.ring)==(s.start+consumed)%1024 and
         after.read(f.POOL_NEXT,2)==(f.FIRST_FREE+accepted)%f.CAPACITY,"Incorrect batching, cursor, or budget semantics")
    diag=case.diag_flag==1 and s.ready==accepted and accepted<limit and not refused
    need(a.delay_stores==b.delay_stores==(list(range(149,-1,-1)) if diag else []),"Incorrect empty-service delay")
    def profile(m):
        return {k:{str(z):m.profile[k,z] for z in (2,4)} for k in sorted({k for k,_ in m.profile})}
    uniq=lambda z:[list(v) for v in sorted(set(z))]
    if extra is not None:extra(a,b,case,left)
    return dict(ring=s.ring,budget=case.budget,ready=s.ready,free=s.free,accepted=accepted,refused=refused,returned=a.result,
                band_start=initial_cursor,band_end=cursors,publications=expected,indices=indices,software_cursor=after.read(f.RX_CUR+4*s.ring),
                ordered=n.hash_events(left),event_count=len(left),state={k:digest(v) for k,v in a.final.items()},
                calls={"parent":uniq(a.seen_calls),"child":uniq(b.seen_calls)},entries={"parent":a.flow,"child":b.flow},
                profile={"parent":profile(a),"child":profile(b)},empty_delay_stores=len(b.delay_stores),
                stack_output={"parent":a.band_ptr,"child":b.band_ptr},independent_complete_store_oracle=legacy)


def run():
    imgs=p.views();size=get(HERE/"PAIR.json")["build"]["sections"][".outer_text"]["bytes"]
    out={}
    for k,c in scenes().items():out[k]=case_run(imgs,c,k in f.SCENES,size)
    return dict(pair=sha(HERE/"PAIR.json"),parent=digest(imgs["parent"][0]),child=digest(imgs["child"][0]),
                cases=out,entry="normal RV32 caller to original public address",modeled_instruction_inputs={"mhartid":f.HART},
                modeled_callees=[],physical=False,irq_synthesized=False,engine_completion_observed=False)


if __name__=="__main__":
    arg=argparse.ArgumentParser();arg.add_argument("--write",action="store_true");arg.add_argument("--only",choices=scenes())
    args=arg.parse_args()
    if args.only:
        need(not args.write,"No partial receipts");c=scenes()[args.only]
        result=case_run(p.views(),c,args.only in f.SCENES,get(HERE/"PAIR.json")["build"]["sections"][".outer_text"]["bytes"])
        print(args.only,result["event_count"],result["publications"])
    else:
        r=run();s=json.dumps(r,sort_keys=True,indent=2)+"\n";dst=HERE/"SERVICE.json"
        if args.write:dst.write_text(s)
        else:need(dst.read_text()==s,"Service receipt differs")
        print(len(r["cases"]),"paired ordinary calls matched, including mixed bands, zero budget and real empty delay")
