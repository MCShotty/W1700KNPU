"""Observe genuine incoming worker calls and control transfers; never read a device register or alter a guest."""
from collections import Counter
import hashlib
import struct
from unicorn import UC_HOOK_BLOCK,UC_HOOK_CODE
import setup_pair as p
from setup_pair import BASE,need,digest
from return_run import transfer,X

# Listing function extents, public caller links from the independently measured W27 cold reset.
WORK={3:(0x8400e3fc,0x8400e7f0,0x84000a6c),5:(0x8400cb0e,0x8400cd1a,0x8400e800)}
PARK=0x840400b2
PARK_LINK={3:0x84045b44,5:0x8404500c}  # Observed independently in the first paired reset.


class Worker:
    def __init__(self,image,hart,vm,add,gethart):
        self.code=image;self.h=hart;self.lo,self.hi,self.link=WORK[hart];self.vm=vm;self.gethart=gethart
        self.entries=[];self.callers=[];self.returns=[];self.parks=[];self.park_count=0
        self.count=Counter();self.sha=hashlib.sha256();self.first=[];self.last=None;self.transfers={};self.pending=None
        self.n=0;self.resumes={};self.expired=[];self.block=0
        self.park_call=[];self.park_arrival=[];self.park_resume=[];self.park_pending=None
        self.reg=lambda i:vm.reg_read(X[i])&0xffffffff
        def caller(vm,pc,size,_):
            if gethart()!=hart:return
            word=self.word(pc,size);branch=transfer(pc,word,size,self.reg)
            need(branch and branch.rd==1 and branch.target==self.lo and branch.fallthrough==self.link,"Incorrect actual incoming public call")
            self.callers.append([pc,word,self.reg(2)])
        def back(vm,pc,size,_):
            if gethart()==hart and self.entries:self.returns.append([pc,self.reg(1),self.reg(2)])
        def park(vm,pc,n,_):
            if gethart()!=hart or not self.entries:return
            self.park_count+=1
            if not self.parks:self.parks.append([pc,self.reg(1),self.reg(2),self.n,self.last])
        def park_call(vm,pc,n,_):
            if gethart()!=hart or not self.entries:return
            word=self.word(pc,n);tr=transfer(pc,word,n,self.reg)
            need(tr and tr.rd==1 and tr.fallthrough==PARK_LINK[hart],"Unidentified parking call: "+str((hart,hex(pc),hex(word),n,tr)))
            self.park_call.append([pc,word,tr.target,tr.fallthrough,self.reg(2)]);self.park_pending=len(self.park_call)-1
            need(len(self.park_call)<=2048,"Parking call samples exceed bound")
        def park_resume(vm,pc,n,_):
            if gethart()==hart and self.park_call:self.park_resume.append([pc,self.reg(1),self.reg(2)])
        add(UC_HOOK_CODE,caller,begin=self.link-4,end=self.link-4)
        add(UC_HOOK_CODE,self.own,begin=self.lo,end=self.hi-1)
        add(UC_HOOK_CODE,back,begin=self.link,end=self.link)
        add(UC_HOOK_CODE,park,begin=PARK,end=PARK)
        at=PARK_LINK[hart];add(UC_HOOK_CODE,park_call,begin=at-4,end=at-4);add(UC_HOOK_CODE,park_resume,begin=at,end=at)

    def word(self,pc,n):
        need(n in (2,4) and BASE<=pc and pc-BASE+n<=len(self.code),"PC not in copied image")
        return int.from_bytes(self.code[pc-BASE:pc-BASE+n],"little")

    def own(self,vm,pc,size,_):
        if self.gethart()!=self.h:return
        self.n+=1;self.count[pc]+=1;self.last=pc
        word=self.word(pc,size);self.sha.update(struct.pack("<IIB",pc,word,size))
        if len(self.first)<12:self.first.append(pc)
        if pc==self.lo:
            need(len(self.callers)==len(self.entries)+1 and self.reg(1)==self.link and self.reg(2)==self.callers[-1][2],"No matching caller instruction")
            self.entries.append([pc,self.reg(1),self.reg(2)])
        if pc in self.resumes:
            for k in self.resumes[pc]:
                row=self.transfers[k]
                if self.reg(1)==pc and self.reg(2)==row["sp"]:row["link_visits"]+=1
        tr=transfer(pc,word,size,self.reg)
        if tr and not self.lo<=tr.target<self.hi:
            key=(pc,tr.target,tr.rd)
            row=self.transfers.setdefault(key,dict(pc=pc,word=word,target=tr.target,rd=tr.rd,link=tr.fallthrough,sp=self.reg(2),issued=0,
                                                  arrivals=0,link_visits=0,first_ordinal=self.n))
            row["issued"]+=1
            if tr.rd==1:self.resumes.setdefault(tr.fallthrough,set()).add(key)
            if self.pending is not None:self.expired.append(self.pending)
            self.pending=key

    def block_entry(self,pc):
        # Confirmation is the target actually fetched in the same hart, not just a decoded destination.
        if self.park_pending is not None and pc==self.park_call[self.park_pending][2]:
            need(self.reg(1)==self.park_call[self.park_pending][3],"Parking call did not install its link")
            self.park_arrival.append([pc,self.reg(1),self.reg(2),self.park_pending]);self.park_pending=None
        if self.pending is not None and pc==self.pending[1]:
            row=self.transfers[self.pending]
            need(row["rd"]!=1 or self.reg(1)==row["link"],"Outgoing call arrived without its real link")
            row["arrivals"]+=1;self.pending=None
        if self.entries and not self.parks:self.block+=1

    def result(self,terminal):
        need(len(self.callers)==len(self.entries)==1 and self.n and not self.expired and self.park_arrival and
             self.parks and self.parks[0][1]==self.park_arrival[-1][1],"Unresolved public invocation / parking arrival: "+str((self.h,len(self.park_call),len(self.park_arrival))))
        return dict(hart=self.h,owner=self.lo,end=self.hi,caller=self.callers,entry=self.entries,owner_instruction_visits=self.n,
                    pc_counts=[[pc,n] for pc,n in sorted(self.count.items())],first_pcs=self.first,last_owner_pc=self.last,
                    owner_stream=self.sha.hexdigest(),outgoing=list(self.transfers.values()),pending=self.pending,
                    original_link_visits=self.returns,first_park=self.parks,park_visits=self.park_count,terminal_pc=terminal,
                    before_first_park_blocks=self.block,registration_observed=False,park_call=self.park_call,
                    park_entry=self.park_arrival,park_link_visits=self.park_resume)


def install(image,vm,add,hart):
    watched={h:Worker(image,h,vm,add,hart) for h in WORK}
    def block(cpu,pc,size,_):
        w=watched.get(hart())
        if w is not None:w.block_entry(pc)
    add(UC_HOOK_BLOCK,block,begin=BASE,end=BASE+len(image)-1)
    return watched
