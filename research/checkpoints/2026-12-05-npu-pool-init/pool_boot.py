"""Measure the fresh, loader-published initializer on its real cold caller, with existing gates unchanged."""
import argparse
from collections import Counter
from contextlib import contextmanager
import json
from pathlib import Path
from unittest.mock import patch
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import riscv_const as rv

import pool_pair as p
from pool_pair import HERE,ROOT,W25,get,need,sha,digest
import return_boot as old_boot
from loop_trace import LoopTrace,X

MARK="W26_COLD "
SCOPE="two-loader-resets/normal-cold/pre-use-pool-initialization"
SLOT=0x3e90469c


def inner(*,descendants=None,watch=None,predecessor=None,fixed_owner=None):
    prev=old_boot.prev;prior=prev.prior;old=prior.w22.parent_boot
    rt=old.co.project_runtime(ROOT);boot=rt.stage_boot_module(ROOT);boot.check_sandbox(ROOT,HERE)
    import reader_boot as rb
    ip=old.co.scoped(rb,ROOT,boot.INGRESS,"ingress_inputs");stage=old.co.scoped(rb,ROOT,boot.DELIVERY,"boot_candidate")
    inp=ip.parent;peer=stage.raw.composition;_,_,expect=rb.read_reference(ROOT,inp);syms,manifest=old.paths(inp)
    hist=get(W25/"BOOT.json");baseline=hist["cohorts"]["child"];w22=get(prior.W22/"BOOT.json");w20=get(prior.w22.PARENT/"PAIR.json")
    imgs=p.views() if descendants is None else descendants
    if descendants is None:need(imgs["parent"]==p.prev.views()["child"],"Not W25 bytes")
    else:
        published=p.views() if predecessor is None else predecessor[0]
        need(imgs["parent"]==published["child"] and imgs["selected"]==published["selected"],"Not a checked direct descendant")
        baseline=get(HERE/"BOOT.json")["cohorts"]["child"]
        if predecessor is not None:
            before=predecessor[1];need((before["code"]["sha256"],before["runtime_data"]["sha256"])==tuple(map(digest,published["child"])),"Wrong cold predecessor")
            baseline=dict(baseline,pre=before)
    features=get(HERE/"PAIR.json")["build"]["symbols"]
    sites=hist["sites"];rows={};observed={};limits={}
    for side in ("parent","child"):
        compiled=side=="child" or descendants is not None
        found={};visits=Counter();first=[];make=rb.observers;install=boot.hooks;active={"in":False};edges=[];getters=[];returned={};reads=[];delays=0
        sequence=[];limit_reads=Counter();cell=0x3e9013a8-0x7e8
        samples={"published":int.from_bytes(imgs[side][1][cell-0x3e900000:cell-0x3e900000+4],"little")}
        def observers(*a,**kw):
            h,f=make(*a,**kw);found["h"]=h;return h,f
        @contextmanager
        def hooks(cpu):
            nonlocal delays
            with install(cpu) as add:
                if cpu is found["h"].cpu and not found.get("installed"):
                    found["installed"]=True
                    for name,at in sites.items():
                        lo,hi=(at["base"],at["base"]+at["bytes"]-1) if isinstance(at,dict) else (at,at)
                        def probe(vm,pc,n,_,name=name):
                            key=found["h"].hart,name
                            if not visits[key]:first.append([*key,pc])
                            visits[key]+=1
                        add(UC_HOOK_CODE,probe,begin=lo,end=hi)
                    reg=lambda i:cpu.reg_read(X[i])&0xffffffff
                    hart=lambda:found["h"].hart
                    if watch is not None:watch(side,cpu,add,hart)
                    trace=LoopTrace(cpu,add,features,compiled,("small","regular","zero"),lambda:active["in"] and hart()==0,
                                    lambda key,row:sequence.append(["fill",key,row["halfwords"],row["ordered"]]))
                    found["trace"]=trace
                    def enter(vm,pc,n,_):
                        need(not active["in"] and hart()==0 and reg(1)==0x84000170,"Wrong public builder invocation")
                        samples["builder_entry"]=int.from_bytes(vm.mem_read(cell,4),"little")
                        active.update({"in":True,"sp":reg(2),"saved":[reg(i) for i in (2,3,4,8,9,*range(18,28))]})
                        edges.append(["entry",hart(),pc,reg(1)])
                    def getter(vm,pc,n,_):
                        link=reg(1)
                        if active["in"] and hart()==0 and link-2 in p.GETTERS:
                            need(reg(10)==p.GETTERS[link-2],"Wrong getter selection");getters.append([reg(10),link,reg(2)])
                            sequence.append(["getter",reg(10),link])
                    def result(vm,pc,n,_):
                        if not active["in"] or hart()!=0:return
                        typ=p.GETTERS[pc-2];need(getters[-1]==[typ,pc,reg(2)] and typ not in returned and reg(10)!=0,"Wrong getter result or continuation")
                        returned[typ]=reg(10)
                    def read(vm,op,a,n,v,_):
                        pc=vm.reg_read(rv.UC_RISCV_REG_PC)
                        if active["in"] and hart()==0 and pc in (0x84004f0a,0x84004f16):
                            need(a==SLOT and n==4,"Different resident input access");reads.append([pc,int.from_bytes(vm.mem_read(a,n),"little")])
                            sequence.append(["resident",pc,bool(reads[-1][1])])
                    def delay(vm,pc,n,_):
                        nonlocal delays
                        if active["in"] and hart()==0 and reg(1)==0x84004f16:
                            need(reg(10)==100,"Different native wait");delays+=1;sequence.append(["wait",reg(10),reg(1)])
                    gp=0x3e9013a8
                    fields={0x3e901b9c:("secondary-pop-selector",4,0x1c),0x3e901ba0:("secondary-pop-companion",4,0),
                            0x3e901ba8:("secondary-put-selector",4,0x1d),0x3e901bac:("secondary-put-companion",4,0),
                            0x3e901bb8:("regular-pop-selector",4,0x13),0x3e901bbc:("regular-pop-companion",4,0),
                            0x3e901bc4:("regular-put-selector",4,0x14),0x3e901bc8:("regular-put-companion",4,0),
                            gp+0x7e0:("secondary-pointer",4,"8a"),gp+0x7dc:("regular-pointer",4,"12"),0x3e901bc0:("last-pointer",4,"1d"),
                            0x3e901ba4:("secondary-consumer",2,0),gp+0x7d8:("secondary-producer",2,0),
                            0x3e901bb4:("regular-consumer",2,0),gp+0x7ec:("regular-producer",2,0)}
                    def fixed_store(vm,op,a,n,value,_):
                        if not active["in"] or hart()!=0:return
                        pc=vm.reg_read(rv.UC_RISCV_REG_PC)
                        if not (p.INIT<=pc<0x84004f4a if fixed_owner is None else fixed_owner(side,a,pc)):return
                        name,width,want=fields[a];actual=returned.get(int(want,16)) if isinstance(want,str) else want
                        need(n==width and value&((1<<(8*n))-1)==actual,"Wrong builder store "+name)
                        sequence.append(["store",name,n,want])
                    for a in fields:add(UC_HOOK_MEM_WRITE,fixed_store,begin=a,end=a)
                    def leave(vm,pc,n,_):
                        if not active["in"]:return
                        need(hart()==0 and reg(1)==pc and reg(10)==0 and active["saved"]==[reg(i) for i in (2,3,4,8,9,*range(18,28))],
                             "Builder did not return to its real caller with preserved ABI")
                        need(trace.joins==["small","regular","zero"] and trace.starts["small"]==returned[0x8a] and
                             trace.starts["regular"]==returned[0x12] and reads and trace.starts["zero"]==reads[-1][1],"Not the three real returned/resident spans")
                        gp=reg(3);word=lambda addr:int.from_bytes(vm.mem_read(addr,4),"little")
                        need((word(gp+0x7e0),word(gp+0x7dc),word(0x3e901bc0))==(returned[0x8a],returned[0x12],returned[0x1d]) and
                             all(bytes(vm.mem_read(a,2))==b"\x00\x00" for a in (0x3e901ba4,gp+0x7d8,0x3e901bb4,gp+0x7ec)),"Missing table publication/cursor clearing")
                        samples["builder_return"]=word(cell)
                        edges.append(["returned",hart(),pc,reg(10)]);active["in"]=False
                    def capacity(vm,op,addr,n,value,_):
                        need(addr==cell and n==4,"Unexpected limit-field width")
                        limit_reads[hart(),vm.reg_read(rv.UC_RISCV_REG_PC),int.from_bytes(vm.mem_read(addr,n),"little")]+=1
                    add(UC_HOOK_MEM_READ,capacity,begin=cell,end=cell+3)
                    for pc,fn in [(p.INIT,enter),(p.GETTER,getter),(p.DELAY,delay),(0x84000170,leave),*((site+2,result) for site in p.GETTERS)]:
                        add(UC_HOOK_CODE,fn,begin=pc,end=pc)
                    add(UC_HOOK_MEM_READ,read,begin=SLOT,end=SLOT+3)
                    def reset_entry(vm,pc,n,_):found["reinit"]=found.get("reinit",0)+1
                    add(UC_HOOK_CODE,reset_entry,begin=p.RESET,end=p.RESET)
                yield add
        with patch.object(rb,"observers",observers),patch.object(boot,"hooks",hooks):
            row,pop=prior.w22.observe("child",boot,rb,stage,inp,peer,w20,{"selected":imgs["selected"],"child":imgs[side]},syms,manifest,expect)
        need(pop==w22["pops"]["child"] and {k:v for k,v in row.items() if k!="pre"}==
             {k:v for k,v in w22["views"]["child"].items() if k!="pre"},"Downstream cold state changed")
        need((row["pre"]["code"]["sha256"],row["pre"]["runtime_data"]["sha256"])==tuple(map(digest,imgs[side])),"Wrong reset bytes")
        record=dict(pre=row["pre"],gate=row["gate"],parked_samples=row["closed_samples"],initializers=row["source_calls"],
                    allocated_id_count=row["pops"],descriptor_count=row["descriptor_event_count"],descriptor_events=row["descriptor_events_sha256"],
                    pop_port_trace=pop["normalized"],l2=row["footprint"]["l2_sha256"],
                    terminal_pcs={str(i):x.reg_read(rv.UC_RISCV_REG_PC) for i,x in found["h"].contexts.items()},
                    observed_sites={k:sum(n for (_,s),n in visits.items() if s==k) for k in sites},first_site_per_hart=first,
                    site_counts_per_hart={str(i):{k:visits[i,k] for k in sites} for i in range(8)})
        need(dict(record,pre=baseline["pre"])==baseline and (side!="parent" or record["pre"]==baseline["pre"]),"Existing W25 probes changed")
        rows[side]=record;tr=found["trace"]
        samples["parked"]=int.from_bytes(found["h"].cpu.mem_read(cell,4),"little")
        limits[side]=dict(samples=samples,reads=[dict(hart=h,pc=pc,value=v,count=n) for (h,pc,v),n in sorted(limit_reads.items())])
        need(len(edges)==2 and not active["in"] and [v[0] for v in getters]==[0x8a,0x12,0x1d] and
             len(tr.sources)==(3 if compiled else 0) and any(v==0 for _,v in reads) and reads[-1][1]!=0,"Missing actual cold initializer or wait evidence")
        need(sum(e[0]=="store" for e in sequence)==15,"Incomplete descriptor, pointer or cursor publication")
        observed[side]=dict(public=edges,getters=getters,sources=tr.sources,loops=tr.rows,rejoin_order=tr.joins,sequence=sequence,
                            resident_reads=[[pc,bool(v)] for pc,v in reads],wait_entries=delays,
                            reinit_public_entries=found.get("reinit",0),pointer_publications_match=True)
    need(observed["parent"]["sequence"]==observed["child"]["sequence"],"Cold builder chronology changed")
    return dict(schema="w26-pool-cold/v1",scope=SCOPE,pair=sha(HERE/"PAIR.json"),previous=sha(W25/"BOOT.json"),sites=sites,cohorts=rows,
                initializer=observed,capacity=limits,physical=False,forced_ready=False,observer_writes=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--inner",action="store_true");ap.add_argument("--write",action="store_true")
    ap.add_argument("--root",type=Path,default=ROOT);a=ap.parse_args();need(a.root.resolve()==ROOT,"Wrong checkout")
    if a.inner:print(MARK+json.dumps(inner(),sort_keys=True),flush=True)
    else:
        prior=old_boot.prev.prior;old=prior.w22.parent_boot;rt=old.co.project_runtime(ROOT)
        paths=(HERE,W25,p.prev.W24,p.prev.outer.W23,prior.W22,prior.w22.PARENT,old.LEAVES,old.COLD,old.OBSERVER)
        result=rt.sandbox_run(ROOT,Path(__file__),label="table-cold",marker=MARK,schema="w26-pool-cold/v1",scope=SCOPE,
                              extra_paths=tuple(x.relative_to(ROOT) for x in paths))
        limits=result.pop("capacity");s=json.dumps(result,sort_keys=True,indent=2)+"\n";dest=HERE/"BOOT.json"
        if a.write:dest.write_text(s)
        else:need(dest.read_text()==s,"Cold pool evidence differs")
        need(limits["child"]==limits["parent"],"Configured limit history differs")
        rc=dict(boot=sha(dest),pair=sha(HERE/"PAIR.json"),cell=0x3e9013a8-0x7e8,cohorts=limits,
                scope="Observed software limit on these checked-loader resets only; the fill-loop bound is independent.",physical=False)
        s=json.dumps(rc,sort_keys=True,indent=2)+"\n";dest=HERE/"CAPACITY.json"
        if a.write:dest.write_text(s)
        else:need(dest.read_text()==s,"Different observed capacity")
        print("Two full closed resets: three getter-owned/resident loops matched and W26 C actually executed")
