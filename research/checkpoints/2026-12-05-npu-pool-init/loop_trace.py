"""Bind complete ordered halfword writes and native rejoin state to the loop that actually executed."""
from hashlib import sha256
import struct
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn import riscv_const as rv
import pool_pair as p
from pool_pair import BASE,LOOPS,need,digest

X=[getattr(rv,"UC_RISCV_REG_X"+str(i)) for i in range(32)]
PC=rv.UC_RISCV_REG_PC


class LoopTrace:
    def __init__(self,cpu,add,symbols,child,labels,enabled=lambda:True,on_finish=None):
        self.cpu,self.add,self.syms,self.child,self.enabled=cpu,add,symbols,child,enabled
        self.active=None;self.rows={};self.sources=[];self.joins=[];self.starts={}
        self.on_finish=on_finish
        for key in labels:
            entry,join,_,_=LOOPS[key]
            def at(vm,pc,size,u,k=key):
                if self.enabled() and self.active!=k:self.start(k)
            def leave(vm,pc,size,u,k=key):
                if self.enabled():self.finish(k)
            add(UC_HOOK_CODE,at,begin=entry,end=entry);add(UC_HOOK_CODE,leave,begin=join,end=join)
        for name in ("w26_index_fill","w26_zero_fill"):
            addr=symbols[name]["pc"]
            def source(vm,pc,n,u,name=name):
                if not self.enabled():return
                need(self.child and self.active is not None and name==self.source_name(self.active),"Wrong compiled loop entry")
                state=self.current;need(self.reg(10)==state["base"] and self.reg(11)==state["size"] and self.reg(2)%16==0,
                                        "Wrong actual C arguments or stack alignment")
                link=self.reg(1);route=self.syms["w26_"+self.active+"_route"]
                need(route["pc"]<=link-4<link<=route["pc"]+route["bytes"] and
                     bytes(vm.mem_read(link-4,4))==p.cold.image.jal(link-4,pc,1),"No true route-to-C link")
                self.sources.append(dict(loop=self.active,entry=pc,link=link,count=self.reg(11)))
            add(UC_HOOK_CODE,source,begin=addr,end=addr)

    def reg(self,i):return self.cpu.reg_read(X[i])&0xffffffff
    def regs(self):return [self.reg(i) for i in range(32)]
    @staticmethod
    def source_name(key):return "w26_zero_fill" if key=="zero" else "w26_index_fill"

    def start(self,key):
        need(self.active is None and key not in self.rows,"Overlapping or repeated invocation of "+key)
        self.active=key;regs=self.regs();size=LOOPS[key][3]
        loc=regs[15] if key=="zero" else regs[14] if key=="reset" else regs[10]
        need(loc and not loc%2 and (loc+2*size)<=0xffffffff and regs[2]%16==0,"Invalid pre-use table span")
        if key=="zero":need(regs[14]==loc+size*2,"Wrong zero-loop bound")
        else:need(regs[15]==0 and regs[13 if key=="reset" else 14]==size,"Wrong index-loop start")
        self.current=dict(base=loc,registers=regs,size=size,count=0,digest=sha256(),store_pcs=set())
        self.starts[key]=loc
        def store(vm,op,address,n,value,_):
            if self.active!=key or not self.enabled():return
            st=self.current;i=st["count"];v=value&0xffff;pc=vm.reg_read(PC)
            need(n==2 and i<size and address==loc+2*i and v==(0 if key=="zero" else i),
                 "Incorrect halfword, destination or sequence in "+key)
            if self.child:
                s=self.syms[self.source_name(key)]
                need(s["pc"]<=pc<s["pc"]+s["bytes"],"A store came from outside the linked C function")
            else:need(pc==LOOPS[key][0],"Wrong native fill-store PC")
            st["digest"].update(struct.pack("<IH",2*i,v));st["count"]+=1;st["store_pcs"].add(pc)
        self.add(UC_HOOK_MEM_WRITE,store,begin=loc,end=loc+2*size-1)

    def finish(self,key):
        need(self.active==key,"Unexpected native continuation "+key)
        st=self.current;n=st["size"];addr=st["base"];expected=st["registers"][:]
        if key=="zero":expected[15]=addr+2*n
        elif key=="reset":expected[14]=addr+2*n;expected[15]=n
        else:expected[10]=addr+2*n;expected[15]=n
        now=self.regs()
        need(now==expected,"Live registers differ at "+key+" rejoin: "+str([i for i in range(32) if now[i]!=expected[i]]))
        buf=bytes(self.cpu.mem_read(addr,2*n))
        need(st["count"]==n and buf==(bytes(2*n) if key=="zero" else struct.pack("<"+str(n)+"H",*range(n))),"Incomplete pool fill")
        self.rows[key]=dict(halfwords=n,ordered=st["digest"].hexdigest(),contents=digest(buf),store_pcs=sorted(st["store_pcs"]),
                            rejoin=LOOPS[key][1],all_registers_matched=True,ra=now[1],sp=now[2])
        self.joins.append(key);self.active=None
        if self.on_finish:self.on_finish(key,self.rows[key])
