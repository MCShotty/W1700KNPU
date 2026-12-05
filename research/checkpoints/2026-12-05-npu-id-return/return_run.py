"""Execute normal public put and pop calls on checked-loader CODE with isolated CPU-owned IDs."""
import argparse
from dataclasses import dataclass
import json
from unicorn import Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn import UC_MEM_READ, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn import riscv_const as rv
import return_pair as p
from return_pair import HERE,BASE,need,sha,digest,get
import outer_run as w24
from native_image import caller_bytes, transfer
from rv_access import store_at

RAM,GP=0x3e900000,0x3e9013a8
TABLE,STACK,CALLER=0x46240000,0x46440000,0x46510000
TABLE_AT,SP=TABLE+128,STACK+0x2e00
SEM=0x1ec03000
PROD,CONS,LIMIT,TAB=GP+0x7ec,RAM+0x1bb4,GP-0x7e8,GP+0x7dc
COUNT,PUTLOCK,POPLOCK,PTR,STATS=RAM+0x1bb0,RAM+0x1bc4,RAM+0x1bb8,RAM+0x1f08,RAM+0x4000
REGIONS=((RAM,0x5000),(TABLE,0x1000),(SEM,0x1000))
X=[getattr(rv,"UC_RISCV_REG_X"+str(i)) for i in range(32)]
PC=rv.UC_RISCV_REG_PC;ABI=(2,3,4,8,9,*range(18,28));U32=0xffffffff
RW,RX=UC_PROT_READ|UC_PROT_WRITE,UC_PROT_READ|UC_PROT_EXEC
PHASES=("status","table","count","cursor","stat","release","caller")


@dataclass(frozen=True)
class Fixture:
    limit:int
    consumer:int
    available:int
    stats:bool
    put_hart:int
    pop_hart:int
    put_slot:int
    pop_slot:int
    total:int=0xfffffffe
    stat:int=0xffffffff
    decorated:bool=False

    @property
    def producer(self):return (self.consumer+self.available+1)%self.limit

    def tokens(self):
        need(2<=self.limit<=0x4000 and 0<=self.available<=self.limit-2 and 0<=self.consumer<self.limit,"Invalid well-formed ring")
        # The extra resident slot is not readable until the next producer advance.
        resident=list(range(self.available+1))
        held=list(range(self.available+1,self.limit))
        return resident,held


class Memory:
    def __init__(self,regions):self.data={a:bytearray(buf) for a,buf in regions.items()}
    def offset(self,a,n):
        for b,buf in self.data.items():
            if b<=a and a+n<=b+len(buf):return buf,a-b
        raise ValueError("Unmapped fixture field")
    def read(self,a,n):
        b,k=self.offset(a,n);return int.from_bytes(b[k:k+n],"little")
    def put(self,a,n,v):
        b,k=self.offset(a,n);b[k:k+n]=(v&((1<<(n*8))-1)).to_bytes(n,"little")
    def frozen(self):return {a:bytes(b) for a,b in self.data.items()}


def ports(hart,slot,generic):
    off=4*(slot&31);bank=((hart&3)<<10) if generic else 0
    return SEM+0x180+off,SEM+bank+off,SEM+bank+0x200+off


def fixture(s,live):
    resident,_=s.tokens()
    need(len(live)>=0x5000 and 0<=s.put_hart<8 and 0<=s.pop_hart<8,"Missing CPU data or invalid hart")
    table_extent=(128+2*s.limit+128+4095)&~4095
    m=Memory({RAM:live[:0x5000],TABLE:bytes([0x5a])*table_extent,SEM:bytes(0x1000)})
    for a,n,v in ((PROD,2,s.producer),(CONS,2,s.consumer),(LIMIT,4,s.limit),(TAB,4,TABLE_AT),(COUNT,4,s.total),
                  (PTR,4,STATS if s.stats else 0),(STATS+0x4c,4,s.stat),(STATS+0x50,4,0xfffffffd),
                  (STATS+0x54,4,17),(GP+0x7f0,4,33),(PUTLOCK,4,s.put_slot),(POPLOCK,4,s.pop_slot)):
        m.put(a,n,v)
    for k,ID in enumerate(resident):m.put(TABLE_AT+2*((s.consumer+k)%s.limit),2,ID)
    replies={}
    for h,slot,banked in ((s.put_hart,s.put_slot,True),(s.pop_hart,s.pop_slot,False)):
        addr=ports(h,slot,banked)[1];status=0x10000|(h<<8)
        need(addr not in replies or replies[addr]==status,"Fixture conflates two distinct modeled status observations")
        replies[addr]=status;m.put(addr,4,status)
    return m.frozen()


class Oracle:
    def __init__(self,before):self.mem=Memory(before);self.events=[];self.end=None
    def r(self,a,n):
        v=self.mem.read(a,n);self.events.append(["r",a,n,v]);return v
    def w(self,a,n,v):
        v&=(1<<(8*n))-1;self.mem.put(a,n,v);self.events.append(["w",a,n,v])
    def bump(self,a):self.w(a,4,self.r(a,4)+1)

    def put(self,s,raw):
        h=s.put_hart;selector=self.r(PUTLOCK,4);request,status,release=ports(h,selector,True)
        self.w(request,4,(h<<8)|0x40);need(self.r(status,4)==(0x10000|(h<<8)),"Expected normal matching status")
        old=self.r(PROD,2);limit=self.r(LIMIT,4);t=self.r(TAB,4);total=self.r(COUNT,4);stat=self.r(PTR,4)
        n=(old+1)&0xffff
        self.w(t+2*old,2,raw);self.w(COUNT,4,total+1);self.w(PROD,2,0 if n==limit else n)
        if stat:self.bump(stat+0x4c)
        need(self.r(PUTLOCK,4)==selector,"Unexpected selector mutation");self.w(release,4,h<<8);self.end=0

    def pop(self,s):
        h=s.pop_hart;selector=self.r(POPLOCK,4);request,status,release=ports(h,selector,False)
        self.w(request,4,(h<<8)|0x40);self.r(status,4)
        old=self.r(CONS,2);limit=self.r(LIMIT,4);n=(old+1)&0xffff;n=0 if n==limit else n
        tail=self.r(PROD,2);stat=self.r(PTR,4)
        if n!=tail:
            self.bump(GP+0x7f0)
            if stat:self.bump(stat+0x50)
            t=self.r(TAB,4);ticket=self.r(t+2*old,2)
            self.w(CONS,2,n);self.end=ticket if ticket<0x8000 else ticket|0xffff0000
        else:
            if stat:self.bump(stat+0x54)
            self.end=U32
        self.w(release,4,h<<8)


def execute(image,before,s,op,raw,child,body_size,stop=None):
    u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32);u.mem_map(BASE,(len(image)+4095)&~4095,RX);u.mem_write(BASE,image)
    for a,b in before.items():u.mem_map(a,len(b),RW);u.mem_write(a,b)
    u.mem_map(STACK,0x3000,RW);u.mem_write(STACK,b"\x69"*0x3000)
    entry,h=(p.PUBLIC,s.put_hart) if op=="put" else (p.POP,s.pop_hart)
    caller=caller_bytes(entry);u.mem_map(CALLER,4096,RX);u.mem_write(CALLER,caller)
    for i in range(1,32):u.reg_write(X[i],0x31cd0000+19*i)
    for i,v in ((2,SP),(3,GP),(10,raw)):u.reg_write(X[i],v)
    reg=lambda i:u.reg_read(X[i])&U32
    abi=lambda:[reg(i) for i in ABI]
    original=abi();observations=[];events=[];pcs=[];marks=[];prev=None;current=None;ret=None;halt=None;save=None
    st=Memory(before);slot=st.read(PROD,2);_,status,release=ports(h,s.put_slot,True)
    cuts={TABLE_AT+2*slot:"table",COUNT:"count",PROD:"cursor",STATS+0x4c:"stat",release:"release"}
    identity=0
    def mark(name,pc):marks.append([name,pc,reg(1),reg(2),reg(10)])
    def hook(vm,pc,size,_):
        nonlocal prev,current,ret,halt,save,identity
        incoming=prev;last=current;current=pc;prev=None
        if pc==CALLER+8:
            need(incoming and incoming.ret and incoming.target==pc and reg(1)==pc and abi()==original,"Caller did not resume with its ABI intact")
            if stop=="caller":halt=pc
            else:ret=reg(10)
            mark("caller",pc);vm.emu_stop();return
        if CALLER<=pc<CALLER+8:word=int.from_bytes(caller[pc-CALLER:pc-CALLER+size],"little")
        else:
            need(size in (2,4) and (op=="put" and p.PUBLIC<=pc<p.POP or op=="pop" and p.POP<=pc<0x84004ccc or
                 op=="put" and (p.ACQUIRE<=pc<0x8400655c or p.HARTID<=pc<p.HARTID+6 or child and p.SELECT<=pc<p.BODY+body_size)),
                 "Execution escaped the ordinary public operation")
            word=int.from_bytes(image[pc-BASE:pc-BASE+size],"little")
        if pc==entry:
            need(incoming and incoming.rd==1 and incoming.target==entry and reg(1)==CALLER+8 and abi()==original,"Wrong public ABI")
            mark("public",pc)
        if op=="put":
            if pc==p.ACQUIRE:
                need(incoming and incoming.pc==p.SITE-4 and incoming.rd==1 and reg(1)==p.SITE and reg(10)==PUTLOCK,"Not the real acquire call")
                save=abi();mark("acquire",pc)
            if pc==p.SITE:
                need(incoming and incoming.ret and incoming.target==p.SITE and reg(10)==0 and abi()==save,"C/body without completed matching acquire")
                mark("acquire-return",pc)
            if pc==p.SELECT:
                need(child and incoming and incoming.rd==0 and incoming.target==p.SELECT and reg(1)==p.SITE,"Bad dispatch")
                mark("select",pc)
            if pc==p.BODY:
                need(child and incoming and incoming.rd==1 and incoming.target==p.BODY and reg(10)==raw and reg(1)==p.SELECT+12,"Incorrect C arguments/link")
                mark("source",pc)
            if pc==p.SELECT+12:
                need(incoming and incoming.ret and incoming.target==pc and abi()==save,"C did not return to the glue with its frame intact")
                mark("source-return",pc)
            if pc==p.EPILOGUE:mark("epilogue",pc)
            if pc==p.RELEASE:
                need(incoming and incoming.pc==p.POP-4 and incoming.rd==0 and incoming.target==p.RELEASE and reg(1)==CALLER+8 and
                     reg(10)==PUTLOCK and abi()==original,"Not the native tail release")
                mark("release",pc)
            if child:need(pc not in (p.SELECT+16,p.SELECT+20),"Normal invocation selected an out-of-domain route")
            if pc==0x840064f4 and stop=="status":
                need(reg(14)==status and not any(e[0]=="r" and e[1]==status for e in events),"Already supplied status")
                halt=pc;vm.emu_stop();return
            access=store_at(word,reg)
            if stop not in (None,"status","caller") and access and cuts.get(access[0])==stop:
                halt=pc;vm.emu_stop();return
        if pc in (p.HARTID,p.POP) and (pc==p.HARTID and op=="put" or pc==p.POP and op=="pop"):
            dest=10 if op=="put" else 12
            need(word==(0xf1402573 if dest==10 else 0xf1402673),"Changed hart-identity instruction")
            if op=="put":
                need(incoming and incoming.rd==1 and incoming.target==p.HARTID and reg(1) in (0x840064c0,0x84006528),"Wrong identity helper call")
            identity+=1
            if h:
                # Unicorn's mhartid is read-only and fixed to zero. Supply just this CSR input for nonzero harts.
                vm.reg_write(X[dest],h);vm.reg_write(PC,pc+4);pcs.append(pc);return
        if last in (p.HARTID,p.POP) and not (op=="put" and last==p.POP):
            need(reg(10 if op=="put" else 12)==h,"Hart identity was not observed")
        pcs.append(pc);prev=transfer(pc,word,size,reg)
    def mem(vm,kind,addr,size,value,_):
        if STACK<=addr<STACK+0x3000:
            need(reg(2)<=addr and addr+size<=SP,"Access outside current caller stack")
            return
        need(any(a<=addr and addr+size<=a+len(b) for a,b in before.items()),"Unexpected data location")
        how="r" if kind==UC_MEM_READ else "w"
        value=int.from_bytes(vm.mem_read(addr,size),"little") if how=="r" else value&((1<<(8*size))-1)
        events.append([how,addr,size,value]);observations.append([current,how,addr,size,value])
    u.hook_add(UC_HOOK_CODE,hook);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,mem)
    u.emu_start(CALLER,0,count=400)
    need((halt is not None and stop is not None or ret is not None and stop is None),"Did not reach requested normal or pending boundary: "+str((stop,hex(u.reg_read(PC)),current)))
    after={a:bytes(u.mem_read(a,len(b))) for a,b in before.items()}
    return dict(events=events,detail=observations,marks=marks,pcs=pcs,ret=ret,halt=halt,after=after,identities=identity)


def sha_events(events):return digest(json.dumps(events,separators=(",",":")).encode())


def single_cases():
    out={}
    for h in (0,1,2,3,4,7):
        for name,count,prod,avail,stats in (("empty",8,3,0,False),("middle",32,9,5,True),("wrap",64,63,7,True),("last-room",8,0,6,False)):
            s=Fixture(count,(prod-avail-1)%count,avail,stats,h,h,0xa3,19,decorated=h%2!=0)
            out[f"h{h}:{name}"]=s
    return out


def compare(imgs,s,id,body_size,stop=None,before=None,op="put"):
    if before is None:
        before=fixture(s,imgs["parent"][1]);need(before==fixture(s,imgs["child"][1]),"Differing seeded named SRAM")
    expected=Oracle(before)
    if op=="put":expected.put(s,id)
    else:expected.pop(s)
    left,right=(execute(imgs[k][0],before,s,op,id,k=="child",body_size,stop) for k in ("parent","child"))
    need(left["events"]==right["events"] and left["ret"]==right["ret"] and left["after"]==right["after"],"Image histories diverged")
    events=left["events"]
    if stop is None:
        need(events==expected.events and left["after"]==expected.mem.frozen() and left["ret"]==expected.end,"Incorrect real operation or unrelated store")
    else:
        need(events==expected.events[:len(events)],"Incorrect ordered prefix")
        partial=Memory(before)
        for mode,at,n,v in events:
            if mode=="w":partial.put(at,n,v)
        need(left["after"]==partial.frozen() and left["ret"] is None and right["halt"] is not None,"Invented progress after observer stop")
    return left,right


def brief(x):
    return dict(ordered=sha_events(x["events"]),events=len(x["events"]),return_word=x["ret"],marks=x["marks"],halt=x["halt"],
                instructions=len(x["pcs"]),identity_visits=x["identities"],state={hex(a):digest(b) for a,b in x["after"].items()})


def run():
    imgs=p.views();n=get(HERE/"PAIR.json")["build"]["sections"][".return_text"]["bytes"];rows={}
    for name,s in single_cases().items():
        ids=s.tokens()[1];raw=ids[0]|(0xa5c30000 if s.decorated else 0);a,b=compare(imgs,s,raw,n)
        state=Memory(b["after"])
        rows[name]=dict(fixture=vars(s),raw=raw,old_slot=s.producer,returned_id=state.read(TABLE_AT+2*s.producer,2),
                        next_producer=state.read(PROD,2),consumer=state.read(CONS,2),total=state.read(COUNT,4),
                        stats=state.read(STATS+0x4c,4) if s.stats else None,
                        parent=brief(a),child=brief(b),written=[[at,width,value] for kind,at,width,value in b["events"] if kind=="w"])
    return dict(pair=sha(HERE/"PAIR.json"),parent=digest(imgs["parent"][0]),child=digest(imgs["child"][0]),cases=rows,
                scope="Public CPU-owned put only; real native acquisition and release execute. Hart 0 executes the CSR directly; only mhartid is modeled for other harts.",
                physical=False,engine_retirement_observed=False,modeled_callees=[])


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");a=ap.parse_args()
    r=run();ss=json.dumps(r,sort_keys=True,indent=2)+"\n";dest=HERE/"RETURN.json"
    if a.write:dest.write_text(ss)
    else:need(dest.read_text()==ss,"Different CPU put evidence")
    print(len(r["cases"]),"normal public puts matched on the two loader images, including the actual native lock helpers")
