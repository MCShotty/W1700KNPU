"""Observe early read frontiers and one delayed ownership echo on the already-linked C writer."""
import argparse
from collections import Counter
import json
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE, UcError

import outer_run as run
from outer_run import HERE, f, ins, n, need, p, sha
from shared_pop import load_address


class Prefix(run.Runtime):
    def __init__(self,image,child,case,initial,body_size,mode):
        super().__init__(image,child,case,initial,body_size)
        self.mode=mode;self.stopped=None;self.polls=Counter();self.loads=Counter();self.stores=0
        self.scratch=0;self.count_addr=None;self.echoes=0
        s=case.fixture
        self.current=f.OUT[s.band]+16*s.band_start+4
        self.next=f.OUT[s.band]+16*((s.band_start+1)&f.BAND_MASK[s.band])+4

    def code(self,vm,pc,size,data):
        if run.FORWARD<=pc<run.FORWARD+514:
            word=int.from_bytes(self.parent[pc-p.BASE:pc-p.BASE+4],"little")
            load=load_address(word,self.reg)
            if load and load[0] in (self.current,self.next):
                phase=("readback" if self.stores else "current") if load[0]==self.current else "next"
                self.polls[phase]+=1
                if self.mode==phase+"-prefix":
                    need(self.active and self.active[0]=="forward","Not observing an ordinary active forwarder")
                    self.stopped=pc;vm.emu_stop();return
                if self.mode=="posted-second" and phase=="readback" and self.polls[phase]==1:
                    # Controlled delayed echo only. Both images have already issued the same real store.
                    need(self.stores==1 and self.value(self.current,4)==0x40800000,"Wrong pre-echo owner word")
                    vm.mem_write(self.current,(0x80000000).to_bytes(4,"little"))
                    self.echoes+=1
        return super().code(vm,pc,size,data)

    def memory(self,vm,op,a,size,value,data):
        if self.active and self.active[0]=="forward":
            if op==UC_MEM_WRITE and a==self.current:self.stores+=1
            elif op!=UC_MEM_WRITE and a in (self.current,self.next):
                phase=("readback" if self.stores else "current") if a==self.current else "next"
                self.loads[phase]+=1
            if op==UC_MEM_WRITE and f.SP-0x1000<=a<f.SP and size==4:
                if self.scratch==0 and value==9999:self.count_addr=a
                if self.count_addr==a:
                    need(value==9999-self.scratch,"Scratch loop did not descend by one")
                    self.scratch+=1
                    if self.scratch==10000:self.count_addr=None
        return super().memory(vm,op,a,size,value,data)

    def execute(self):
        # An explicitly pending instruction is distinct from a fault or running out of instructions.
        h1=self.vm.hook_add(UC_HOOK_CODE,self.code)
        h2=self.vm.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,self.memory)
        try:self.vm.emu_start(ins.CALLER,0,count=n.LIMIT)
        finally:self.vm.hook_del(h2);self.vm.hook_del(h1)
        pc=self.vm.reg_read(n.PC)
        if self.stopped is None:need(pc==ins.CALLER+8 and self.result==1 and self.active is None,"No real service return")
        else:need(pc==self.stopped and self.result is None and self.active[0]=="forward","Wrong pre-load stop")
        return {name:bytes(self.vm.mem_read(addr,size)) for name,addr,size in f.REGIONS}


def capture():
    views=p.views();body=p.get(HERE/"PAIR.json")["build"]["sections"][".outer_text"]["bytes"];rows={}
    for band in (0,1):
        s=f.Schedule(1-band,band,1023,f.BAND_MASK[band],1,1,2);c=run.Case(s,1);initial=run.setup(c)
        for mode in ("current-prefix","next-prefix","readback-prefix","posted-second"):
            observed=[]
            for name in ("parent","child"):
                cpu=Prefix(views[name][0],name=="child",c,initial,body,mode);mem=cpu.execute();state=f.Fixture(mem)
                events=[e for e,pc in cpu.events]
                pub=[(e[1],e[3]) for e in events if e[0]=="w" and e[1] in (f.RXREG,f.RXREG+16,f.PORT[0]+8,f.PORT[1]+8)]
                row=dict(stopped=cpu.stopped,polls=dict(cpu.polls),reads=dict(cpu.loads),owner_stores=cpu.stores,echoes=cpu.echoes,
                         scratch_stores=cpu.scratch,returned=cpu.result,ports=pub,cursor=state.read(f.RX_CUR+4*s.ring),
                         id_cursor=state.read(f.POOL_NEXT,2),source_status=state.read(f.slot(s.ring,s.start)+4),
                         txwi_unchanged=all(initial["txwi"+str(b)]==mem["txwi"+str(b)] for b in (0,1)),
                         outgoing_cursor=state.read(f.BAND_CUR[band],2),ordered=n.hash_events(events),
                         state={k:ins.digest(v) for k,v in mem.items()})
                need(row["source_status"]==0x800 and row["id_cursor"]==251,"Prefix did not pass native pop and rearm")
                if mode.endswith("-prefix"):
                    phase=mode.removesuffix("-prefix")
                    need(not pub and row["cursor"]==1023 and row["outgoing_cursor"]==s.band_start and
                         row["txwi_unchanged"]==(phase!="readback") and cpu.stores==int(phase=="readback") and
                         cpu.polls[phase]==1 and cpu.loads[phase]==0 and not cpu.scratch and not cpu.echoes,"Wrong pre-retirement frontier")
                else:
                    need(cpu.scratch==10000 and cpu.echoes==1 and cpu.stores==2 and cpu.loads["readback"]==2 and
                         row["cursor"]==0 and row["outgoing_cursor"]==0 and len(pub)==2,"Did not exercise bounded early retry")
                observed.append(row)
            need(observed[0]==observed[1],"Outer frame changed the writer's actual prefix")
            rows[f"{band}:{mode}"]=observed[0]
    return dict(pair=sha(HERE/"PAIR.json"),cases=rows,physical=False,irq_synthesized=False,
                scope="Isolated callable prefixes. A stopped status load has not executed. Posted-second models one delayed echo; no device retirement.")


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");a=ap.parse_args()
    r=capture();s=json.dumps(r,sort_keys=True,indent=2)+"\n";dest=HERE/"PREFIX.json"
    if a.write:dest.write_text(s)
    else:need(dest.read_text()==s,"Prefix evidence differs")
    print("8 full-image paired handoff prefixes and delayed-echo schedules matched")
