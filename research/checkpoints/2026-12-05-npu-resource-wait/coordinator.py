"""Continue the checked coordinator at W20's actual table boundary, with passive descriptor provenance."""
import hashlib
import json
import struct
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn import riscv_const as rv
import test_native_wifi_boot as wifi
from wait_pair import W30,get,need,digest
from return_run import X,PC
from consumers import token

class Coordinator:
    def __init__(self,h,add,mon,legacy):
        self.h=h;self.add=add;self.m=mon;self.leg=legacy;self.proof=None
    def finish(self):
        h=self.h;u=h.cpu;m=self.m;old=self.leg.w22.parent_boot;table=get(old.LEAVES/"PAIR.json")["build"]["symbols"]["tables"]["pc"]
        need(getattr(h,"raw_cold_ring_gate",None) and h.run(u.reg_read(PC),[table])==u.reg_read(PC)==table and
             h.l2_writes*4==wifi.L2_BYTES and bytes(u.mem_read(wifi.L2,wifi.L2_BYTES))==bytes(wifi.L2_BYTES),"Incomplete original full L2 clear")
        # The checked image has already finished clearing. End only the fixture's clear observer at its real boundary.
        h.l2_clear_active=False
        gate,park=h.raw_cold_ring_gate;need(gate==0x84047000,"Different selected gate")
        s=get(self.leg.w22.PARENT/"PAIR.json")["build"]["symbols"]["w19_rx_setup_9fc8"];active=False;base=None;ids=[];credits=[];waits={};installed=set();links=[]
        source_reads=m.values["txpkt"]["events"];paired=[];pop_order=0
        def at(pc,fn):self.add(UC_HOOK_CODE,fn,begin=pc,end=pc)
        def reg(i):return u.reg_read(X[i])&0xffffffff
        def on_return(fn):
            pc=reg(1);waits.setdefault(pc,[]).append((reg(2),fn))
            if pc in installed:return
            installed.add(pc)
            def hit(vm,pc,n,_):
                pending=waits.get(pc,[])
                while pending and pending[-1][0]==reg(2):
                    _,complete=pending.pop();complete()
            at(pc,hit)
        def enter(vm,pc,n,_):
            nonlocal active
            need(not active and h.hart==0,"Nested startup RX");active=True;links.append(reg(1))
            def end():
                nonlocal active
                active=False
            on_return(end)
        def getter(vm,pc,n,_):
            if active and reg(10)==0x182:
                def done():
                    nonlocal base
                    need(base is None,"Repeated ring allocation");base=reg(10)
                on_return(done)
        def pop(vm,pc,n,_):
            if active:
                def done():
                    nonlocal pop_order
                    idx=len(ids);v=reg(10);need(v==idx,"Changed ordinary ID sequence");ids.append(v);credits.append(["id",idx,v]);pop_order=m.next()
                on_return(done)
        at(s["pc"],enter);at(old.GET,getter);at(self.leg.w22.TARGET,pop)
        def mem(vm,op,a,n,v,_):
            if not active or base is None:return
            if a==0x3e9046dc:
                need(n==4 and v==len(ids),"Unexpected posted-credit value");credits.append(["count",len(ids)-1,v]);return
            if not base<=a<base+0x10000:return
            idx,field=divmod(a-base,32);need(n==4 and idx==len(ids)-1 and field in (4,8),"Unexpected descriptor observation")
            if field==8:
                rd=source_reads[-1];need(rd["kind"]=="read" and rd["hart"]==0 and pop_order<rd["order"] and rd["value"]!="zero","No actual declaration read after this ID returned")
                order=m.next();paired.append([idx,pop_order,rd["order"],order,rd["pc"],vm.reg_read(PC),rd["value"]])
            credits.append(["pointer" if field==8 else "metadata",idx,v&0xffffffff])
        self.add(UC_HOOK_MEM_WRITE,mem,begin=wifi.L2,end=wifi.L2+wifi.L2_BYTES-1);self.add(UC_HOOK_MEM_WRITE,mem,begin=0x3e9046dc,end=0x3e9046df)
        need(h.run(table,[gate])==gate and not active and base is not None and len(links)==1,"Did not see the complete RX initializer")
        footprint=wifi.footprints(h);ref=get(W30/"BOOT.json")["cohorts"]["child"]
        event_digest=digest(json.dumps(credits,separators=(",",":")).encode());id_digest=digest(struct.pack("<2048I",*ids))
        need(len(credits)==8192 and [x[0] for x in credits]==["id","pointer","count","metadata"]*2048 and
             event_digest==ref["descriptor_hash"] and id_digest==ref["id_order"] and footprint["l2_sha256"]==ref["l2_hash"],"Prior descriptor or L2 results changed")
        need(len(paired)==2048 and len({v[2] for v in paired})==2048 and len({v[6] for v in paired})==1,"Not one independent declaration read per descriptor")
        regs=lambda:[h.get32(0x1ec0d000+x) for x in (0xa0,0xa4,0xb0,0xb4,0x180,0x190)]
        prior=regs();need(h.run(gate,[park])==park and m.snap()==dict(epoch=1,mask=1) and u.reg_read(rv.UC_RISCV_REG_MSTATUS)&8 and
                          regs()==prior and h.get32(0x3e904708)==h.get32(0x3e90472c)==0,"Normal gate did not park without ring writes")
        h.contexts[0]=u.context_save()
        self.proof=dict(table_boundary=table,clear_words=h.l2_writes,rx_entry=s["pc"],rx_bytes=s["bytes"],caller_link=links[0],ids=len(ids),id_order=id_digest,
                        descriptor_events=len(credits),descriptor_hash=event_digest,l2_hash=footprint["l2_sha256"],observed_read_pairs=len(paired),value=paired[0][6],
                        read_pcs=sorted({v[4] for v in paired}),descriptor_store_pcs=sorted({v[5] for v in paired}),first=paired[0][:4],last=paired[-1][:4],
                        pair_sequence=digest(json.dumps(paired,separators=(",",":")).encode()),gate=gate,park=park,rings_unchanged=True)
        self.paired=paired
