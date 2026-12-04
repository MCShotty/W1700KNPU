"""Explicit availability/readback schedules on local storage; unresolved reads stop before retirement."""
import argparse
from collections import Counter
import json

from handoff_pair import BASE,HERE,get,need,sha
from service_run import OUT,REG,MASK,STATS,SP,SCENES,images,run_case
import forward_pair as full
from shared_pop import load_address
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE


class Schedule:
    def __init__(self,mode):
        self.mode=mode;self.stopped=None;self.polls=Counter();self.completed=Counter();self.log=[];self.offers=[]
        self.decreasing={};self.ranges=[];self.pcs={};self.published=0;self.region=None;self.retries=0;self.readback_number=0

    def prepare(self,vm,ring,band,start,index,kind):
        self.band=band;self.index=index
        self.current=OUT[band]+index*16+4;self.lookahead=OUT[band]+((index+1)&MASK[band])*16+4
        self.stat158=STATS[band]+0x158;self.stat188=STATS[band]+0x188;self.stat180=STATS[band]+0x180
        self.targets={"current":self.current,"next":self.lookahead}
        self.busy=({"current","next"} if self.mode=="both-offered" else
                   {"current"} if self.mode in ("current-offered","current-pending") else
                   {"next"} if self.mode in ("next-offered","next-pending") else set())
        for what in self.busy:vm.mem_write(self.targets[what],(0x40800000).to_bytes(4,"little"))
        self.first_frame=True;self.finished_wait=set()
    def diagnostic(self,words):
        need(words==[(0x8401ce74,0x8401ce98)[self.band],self.index,77+self.band],"Unexpected logger arguments")
        self.log.append(words)
    def before_read(self,vm,addr,width,pc):
        pass
    def seen(self,op,addr,width,value,pc):
        if not self.first_frame:return
        if op=="w" and addr==self.current:
            self.published+=1
        if op=="w" and addr in (self.stat158,self.stat188,self.stat180):
            which={self.stat158:"current",self.stat188:"next",self.stat180:"readback"}[addr]
            self.completed[which+"-counter"]+=1
        if op=="r" and self.region is not None and addr==self.region[0]:
            what=self.region[1];self.completed[what]+=1
            self.pcs.setdefault(what,[]).append(pc)
            self.region=None
    def install(self,vm,image,entry,reg):
        def at(u,pc,n,_):
            if not self.first_frame:return
            word=int.from_bytes(image[pc-BASE:pc-BASE+4],"little");load=load_address(word,reg)
            if not load:return
            a=load[0]
            if a not in (self.current,self.lookahead):return
            which=("readback" if self.published else "current") if a==self.current else "next"
            self.polls[which]+=1;num=self.polls[which]
            if ((self.mode==which+"-pending" and num==2) or (self.mode=="readback-pending" and which=="readback" and num==1)):
                self.stopped=pc;u.emu_stop();return
            if which in self.busy and num==2:
                # Explicit external availability on the second attempt; never advance a blocked CPU manually.
                u.mem_write(a,(0x80000000).to_bytes(4,"little"));self.offers.append(which)
            if which=="readback" and self.mode=="posted-on-second" and num==1:
                # The CPU issued an ownership store against available storage; the first model echo still shows the prior word.
                u.mem_write(a,(0x80000000).to_bytes(4,"little"))
            self.region=(a,which)
        def spill(u,op,a,n,value,_):
            if n!=4 or not self.first_frame:return
            key=(u.reg_read(self.pc_reg),a);v=value&0xffffffff
            if v==9999:self.decreasing[key]=9999
            elif key in self.decreasing:
                need(v==self.decreasing[key]-1,"Delay scratch did not descend by one")
                if v==0:
                    del self.decreasing[key];self.ranges.append(key[0])
                else:self.decreasing[key]=v
        from unicorn import riscv_const as rv
        self.pc_reg=rv.UC_RISCV_REG_PC
        end=entry+(get(HERE/"FULL_PAIR.json")["build"]["function_bytes"] if entry==full.TARGET else 0x33e)
        vm.hook_add(UC_HOOK_CODE,at,begin=entry,end=end-1)
        vm.hook_add(UC_HOOK_MEM_WRITE,spill,begin=SP-0x1000,end=SP-0x80)
        def returned(u,pc,n,_):self.first_frame=False
        vm.hook_add(UC_HOOK_CODE,returned,begin=0x84009eba,end=0x84009eba)
    def report(self):
        need(not self.decreasing and self.region is None,"Incomplete retired access or scratch countdown")
        return dict(mode=self.mode,attempts=dict(self.polls),retired=dict(self.completed),offers=self.offers,
                    diagnostic_arguments=self.log,full_countdowns=len(self.ranges),ownership_stores=self.published,pending=self.stopped is not None)


def run():
    raw=images();cases={}
    for scene in ("one-native-fields","other-cross-band"):
        band=SCENES[scene][1]
        for mode in ("current-offered","next-offered","both-offered","current-pending","next-pending","readback-pending","posted-on-second"):
            by_image={};observed_pcs={}
            for name,image in raw.items():
                model=Schedule(mode);r=run_case(image,name,scene,delay=model);by_image[name]=r
                observed_pcs[name]=dict(pending_pc=model.stopped,first_retired_status_sites={k:v[0] for k,v in model.pcs.items()},
                                        countdown_stores=sorted(set(model.ranges)))
            a,b,c=by_image.values()
            need(a==b==c,"Different poll/transaction behavior: "+scene+" "+mode)
            delay=a["delay"]
            if a["partial"]:
                need(a["source_slot_rearmed"] and a["allocated_cursor"]==251 and not a["source_cursor_advanced"] and not a["indices"] and
                     a["band_cursor"]==SCENES[scene][3],"Unproved forward progress at pending read")
                need(a["tx_unchanged"]==(mode!="readback-pending") and
                     (delay["ownership_stores"]==1 if mode=="readback-pending" else delay["ownership_stores"]==0),"Wrong pending cut")
            want=2 if mode=="both-offered" else 0 if mode=="readback-pending" else 1
            need(delay["full_countdowns"]==want,"Missing native 10,000-store delay")
            if mode=="posted-on-second":need(delay["retired"]["readback-counter"]==1,"Missing readback retry")
            cases[f"{band}:{mode}"]=dict(record=a,pcs=observed_pcs)
    return dict(pair=sha(HERE/"PAIR.json"),full_pair=sha(HERE/"FULL_PAIR.json"),cases=cases,physical=False,
                scope="Modeled legal slot offers and posted readbacks; instruction entry stops an unresolved read. No device completion, TX token release or live admission.")


if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--write",action="store_true");a=p.parse_args()
    r=run();s=json.dumps(r,sort_keys=True,indent=2)+"\n";f=HERE/"WAITS.json"
    if a.write:f.write_text(s)
    else:need(f.read_bytes()==s.encode(),"Different wait or pending state")
    print(len(r["cases"]),"three-image band wait/readback schedules, including pre-retirement cuts")
