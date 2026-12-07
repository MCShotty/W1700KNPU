"""Observe fixed CPU declaration cells, both decisions, and the bounded normal initialization clear."""
import struct
import hashlib
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from wait_pair import BASE,FIELD,FIRST,RETRY,WAIT,SPAN,START,DELAY,need,digest
from return_run import X,PC
import test_boot_irq_installation as irq

CELLS={"txcheck":FIELD,"pkt":0x3e90396c,"txpkt":0x3e902ab8,"ba":0x3e902ce4}
def token(v):return digest(struct.pack("<I",v&0xffffffff)) if v else "zero"
def vec_hash(g):return digest(struct.pack("<32I",*g))

class Observations:
    def __init__(self,h,side,add,park_base,epoch):
        self.h=h;self.side=side;self.vm=h.cpu;self.phase="reset";self.events=[];self.values={};self.regs={};self.decisions=[];self.active=None
        self.park=[];self.park_base=park_base;self.epoch=epoch;self.ord=0;self.delay=[];self.c=[];self.cleared=0;self.clear_pcs=set();self.hasher=hashlib.sha256();self.clear_ord=[]
        def hook(pc,cb):add(UC_HOOK_CODE,cb,begin=pc,end=pc)
        for k,cell in CELLS.items():
            self.values[k]=dict(initial=token(self.word(cell)),events=[])
            def access(vm,op,a,n,v,_,k=k,cell=cell,write=False):
                need(n==4 and a==cell,"Partial CPU declaration access")
                pc=vm.reg_read(PC);before=self.word(a);value=(v&0xffffffff) if write else before
                row=dict(order=self.next(),kind="write" if write else "read",pc=pc,hart=h.hart,phase=self.phase,value=token(value))
                if write:row["previous"]=token(before)
                self.values[k]["events"].append(row)
                if k=="txcheck" and self.active is not None and not write:
                    need("load" not in self.active and pc==(self.active["start"] if side=="parent" else START+48),"Unexpected resident decision read")
                    self.active["load"]=dict(pc=pc,width=n,value=token(value),order=row["order"]);self.active["_value"]=value
            add(UC_HOOK_MEM_READ,access,begin=cell,end=cell+3)
            add(UC_HOOK_MEM_WRITE,lambda *args,cb=access:cb(*args,write=True),begin=cell,end=cell+3)
        def start(vm,pc,n,_):
            need(self.active is None and h.hart==0 and self.reg(8)==FIELD,"Wrong native decision context")
            key="first" if pc==FIRST else "retry";need(key not in self.regs,"Repeated decision in this issued sequence")
            self.active=dict(site=key,start=pc,order=self.next(),hart=h.hart);self.regs[key]={"before":self.vector()}
        def finish(vm,pc,n,_):
            d=self.active
            if d is None:return
            word=d.pop("_value");need(pc==(SPAN if word else WAIT) and self.reg(15)==word,"Wrong decoded native continuation")
            after=self.vector();old=self.regs[d["site"]]["before"].copy();old[15]=word;need(after==old,"Different register at actual continuation")
            self.regs[d["site"]]["after"]=after;d.update(join=pc,nonzero=bool(word),joined=self.next(),cuts={k:dict(gpr=vec_hash(v),sp=v[2],ra=v[1]) for k,v in self.regs[d["site"]].items()})
            self.decisions.append(d);self.active=None
        for pc in (FIRST,RETRY):hook(pc,start)
        for pc in (WAIT,SPAN):hook(pc,finish)
        def reader(vm,pc,n,_):
            need(side=="child" and self.active and self.reg(1)==START+16,"Incorrect compiled reader call")
            self.c.append(dict(site=self.active["site"],pc=pc,link=self.reg(1),order=self.next()))
        hook(START+44,reader)
        def delay(vm,pc,n,_):
            if self.reg(1)==RETRY:self.delay.append(dict(pc=pc,argument=self.reg(10),link=self.reg(1),order=self.next()))
        hook(DELAY,delay)
        def parked(vm,op,a,n,v,_):
            if self.phase.startswith("sleep"):
                need(n==4 and (a-park_base)%4==0,"Unaligned parked word")
                self.park.append(dict(hart=h.hart,slot=(a-park_base)//4,epoch=v&0xffffffff,prior=self.word(a),pc=vm.reg_read(PC),phase=self.phase,order=self.next()))
        add(UC_HOOK_MEM_WRITE,parked,begin=park_base,end=park_base+31)
        self.clear_before=digest(bytes(self.vm.mem_read(irq.TX,0xe000)))
        def clear(vm,op,a,n,v,_):
            need(n==2 and v==0 and a==irq.TX+self.cleared*2,"Unexpected halfword clear sequence")
            if self.cleared==0:self.clear_ord.append(self.next())
            self.hasher.update(struct.pack("<IHH",a-irq.TX,n,v));self.cleared+=1;self.clear_pcs.add(vm.reg_read(PC))
            if self.cleared==28672:self.clear_ord.append(self.next())
        add(UC_HOOK_MEM_WRITE,clear,begin=irq.TX,end=irq.TX+0xdfff)
    def next(self):self.ord+=1;return self.ord
    def reg(self,i):return self.vm.reg_read(X[i])&0xffffffff
    def word(self,a):return int.from_bytes(self.vm.mem_read(a,4),"little")
    def vector(self):return [self.reg(i) for i in range(32)]
    def snap(self):
        epoch=self.word(self.epoch)
        return dict(epoch=epoch,mask=sum(1<<i for i in range(8) if epoch!=0 and self.word(self.park_base+i*4)==epoch))
    def result(self):
        for k,a in CELLS.items():self.values[k]["final"]=token(self.word(a))
        need([v["site"] for v in self.decisions]==["first","retry"] and [v["nonzero"] for v in self.decisions]==[False,True] and
             len(self.delay)==1 and self.delay[0]["argument"]==100,"Wrong nominal wait")
        need(self.h.clear_count==self.cleared==28672 and len(self.clear_pcs)==1 and len(self.clear_ord)==2 and
             self.decisions[1]["joined"]<self.clear_ord[0]<self.clear_ord[1],"Inconsistent real clear")
        need(len(self.c)==(2 if self.side=="child" else 0),"Wrong source-reader count")
        after=bytes(self.vm.mem_read(irq.TX,0xe000));need(after==bytes(0xe000),"Clear missing from fixture")
        return dict(cells=self.values,decisions=self.decisions,reader=self.c,delay=self.delay,park_writes=self.park,
                    clear=dict(halfwords=self.cleared,bytes=len(after),first_offset=0,last_offset=len(after)-2,before=self.clear_before,after=digest(after),sequence=self.hasher.hexdigest(),
                               pcs=sorted(self.clear_pcs),first_order=self.clear_ord[0],last_order=self.clear_ord[1]))
