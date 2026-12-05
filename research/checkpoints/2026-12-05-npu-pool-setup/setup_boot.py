"""Fresh normal reset: prove fixed-store provenance, all CPU joins, and the two observed worker lifecycles."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
import setup_pair as p
from setup_pair import HERE,ROOT,W27,W26,BASE,get,need,sha,digest
import pool_boot as cold
import secondary_cold as w27
from loop_trace import X,PC
from rv_access import store_at
import work_trace
MARK="W28_COLD "
SCOPE="cold-pool-setup/actual-registers-and-worker-progress"
GP=0x3e9013a8
FIELDS={a:(4,pc,"boot",v) for (a,v),pc in zip(p.DESC,(0x84004e7c,0x84004e84,0x84004e8e,0x84004e96,0x84004ea0,0x84004ea8,0x84004eb8,0x84004ec2),strict=True)}
FIELDS.update({GP+0x7e0:(4,0x84004eca,"small_ptr","8a"),0x3e901ba4:(2,0x84004ee4,"small_clear",0),GP+0x7d8:(2,0x84004ee8,"small_clear",0),
               GP+0x7dc:(4,0x84004eee,"regular_ptr","12"),0x3e901bc0:(4,0x84004f34,"finish","1d"),0x3e901bb4:(2,0x84004f3c,"finish",0),GP+0x7ec:(2,0x84004f40,"finish",0)})
norm=w27.sha_normalized


def phase_probe(side,code,vm,add,hart,sy):
    active=False;leaf=0;stages={};stores=[];calls=[];current=None
    regs=lambda:[vm.reg_read(i)&0xffffffff for i in X]
    def one(f,addr):add(UC_HOOK_CODE,f,begin=addr,end=addr)
    def enter(vm,pc,n,_):
        nonlocal active
        need(not active and hart()==0 and vm.reg_read(X[1])==0x84000170,"Wrong cold caller");active=True
    def leave(vm,pc,n,_):
        nonlocal active
        if hart()==0:active=False
    def standalone(vm,pc,n,_):
        nonlocal leaf
        leaf+=1
    one(enter,p.INIT);one(leave,0x84000170);one(standalone,p.LEAF)
    for k,(site,join,name) in p.PATHS.items():
        if k=="stand":continue
        def begin(vm,pc,n,_,k=k):
            nonlocal current
            if not active or hart()!=0:return
            need(current is None and k not in stages,"Overlapping setup stages");current=k;stages[k]={"before":regs()}
        def end(vm,pc,n,_,k=k):
            nonlocal current
            if not active or hart()!=0:return
            need(current==k,"Different native continuation");stages[k]["after"]=regs();current=None
        one(begin,site);one(end,join)
    for name in {v[2] for v in p.PATHS.values()}:
        entry=sy["w28_"+name]["pc"]
        def call(vm,pc,n,_,name=name):
            need(active and hart()==0 and side=="child" and current is not None and p.PATHS[current][2]==name,"Unexpected source entry")
            z=regs();link=z[1];start=stages[current]["before"];route=sy["w28_"+current+"_route"]
            need(route["pc"]<=link-4<link<=route["pc"]+route["bytes"] and code[link-4-BASE:link-BASE]==p.cold.image.jal(link-4,pc,1),
                 "Missing real adapter call")
            if current in ("small_ptr","regular_ptr"):need(z[10:12]==[GP+(0x7e0 if current=="small_ptr" else 0x7dc),start[10]],"Wrong pointer operands")
            if current=="small_clear":need(z[10]==GP,"Wrong clear operand")
            if current=="finish":need(z[10:12]==[GP,start[10]],"Wrong final publication operands")
            calls.append([current,name,pc,link])
        one(call,entry)
    def event(vm,op,addr,n,val,_):
        if not active or hart()!=0:return
        pc=vm.reg_read(PC);width,native,phase,expected=FIELDS[addr]
        if current!=phase:return
        name=p.PATHS[phase][2];s=sy["w28_"+name]
        need(width==n and (pc==native if side=="parent" else s["pc"]<=pc<s["pc"]+s["bytes"]),"Unattributed setup write")
        word=int.from_bytes(code[pc-BASE:pc-BASE+4],"little")
        need(store_at(word,lambda i:vm.reg_read(X[i])&0xffffffff)==(addr,n),"Different decoded store destination/width")
        x=val&((1<<(n*8))-1)
        if isinstance(expected,str):need(x==stages[current]["before"][10] and x!=0,"Pointer did not come from actual getter")
        else:need(x==expected,"Unexpected fixed word")
        stores.append(dict(phase=phase,cell=addr,width=n,pc=pc,value=expected,instruction=word&((1<<((4 if word&3==3 else 2)*8))-1)))
    for addr in FIELDS:add(UC_HOOK_MEM_WRITE,event,begin=addr,end=addr)
    def result():
        need(not active and current is None and len(stores)==15 and len(calls)==(5 if side=="child" else 0),"Missing cold setup evidence")
        return dict(stages=stages,stores=stores,calls=calls,standalone=leaf)
    return result


def inner(extra_watch=None):
    ims=p.views();published=p.prev.views();earlier=get(W27/"BOOT.json");base=get(W26/"BOOT.json");cap=get(W26/"CAPACITY.json")
    sy=get(HERE/"PAIR.json")["build"]["symbols"];phase={};work={};vis={};first={};resident={}
    def watch(side,cpu,add,hart):
        code=ims[side][0];phase[side]=phase_probe(side,code,cpu,add,hart,sy);work[side]=work_trace.install(code,cpu,add,hart)
        if extra_watch is not None:extra_watch(side,cpu,add,hart)
        cell=cold.SLOT;log=[];resident[side]=log
        def token(value):return digest(struct.pack("<I",value)) if value else "zero"
        initial=int.from_bytes(ims[side][1][cell-0x3e900000:cell-0x3e900000+4],"little");log.append(["published",token(initial)])
        def write(vm,op,a,n,v,_):
            pc=vm.reg_read(PC);word=int.from_bytes(code[pc-BASE:pc-BASE+4],"little")
            need(n==4 and a==cell and store_at(word,lambda i:vm.reg_read(X[i])&0xffffffff)==(cell,4),"Not a decoded guest resident-pointer store")
            log.append(["guest-store",hart(),pc,token(v&0xffffffff)])
        def read(vm,op,a,n,v,_):
            pc=vm.reg_read(PC)
            if hart()==0 and pc in (0x84004f0a,0x84004f16):
                need(a==cell and n==4,"Unexpected resident-pointer read");log.append(["builder-read",hart(),pc,token(int.from_bytes(vm.mem_read(a,n),"little"))])
        def delay(vm,pc,n,_):
            if hart()==0 and vm.reg_read(X[1])==0x84004f16:log.append(["native-wait",hart(),pc,vm.reg_read(X[10])])
        add(UC_HOOK_MEM_READ,read,begin=cell,end=cell+3);add(UC_HOOK_MEM_WRITE,write,begin=cell,end=cell+3);add(UC_HOOK_CODE,delay,begin=p.w26.DELAY,end=p.w26.DELAY)
        counts=Counter();hits=[];vis[side]=counts;first[side]=hits
        for label,pc in earlier["sites"].items():
            def record(vm,pc,n,_,label=label):
                key=hart(),label
                if not counts[key]:hits.append([*key,pc,vm.reg_read(X[1])])
                counts[key]+=1
            add(UC_HOOK_CODE,record,begin=pc,end=pc)
    def fixed_owner(side,a,pc):
        width,native,phase,val=FIELDS[a];s=sy["w28_"+p.PATHS[phase][2]]
        return pc==native if side=="parent" else s["pc"]<=pc<s["pc"]+s["bytes"]
    r=cold.inner(descendants=ims,predecessor=(published,earlier["cohorts"]["child"]["pre"]),watch=watch,fixed_owner=fixed_owner)
    rows={};phases={};workers={};captures={}
    for side,v in r["cohorts"].items():
        w=earlier["cohorts"]["child"];total={k:sum(vis[side][h,k] for h in range(8)) for k in earlier["sites"]}
        invariant={k:x for k,x in v.items() if k!="pre"}
        need(norm(invariant)==w["inherited_cohort"] and norm(r["initializer"][side])==w["builder"] and norm(r["capacity"][side])==w["capacity"] and
             total==w["visits"] and first[side]==w["first"],"Existing W27/W26 cold behavior changed")
        rows[side]=dict(pre=v["pre"],inherited=norm(invariant),builder=w["builder"],capacity=w["capacity"],secondary_visits=total,
                        allocated_ids=v["allocated_id_count"],descriptor_effects=v["descriptor_count"],park=v["parked_samples"][-1],
                        terminal_pcs=v["terminal_pcs"],initializer=r["initializer"][side],limit=r["capacity"][side])
        phases[side]=phase[side]();captures[side]=phases[side].pop("stages")
        workers[side]={str(h):z.result(v["terminal_pcs"][str(h)]) for h,z in work[side].items()}
    need(captures["parent"]==captures["child"],"Full architectural registers changed at a native cutpoint: "+str([
        (k,when,i,hex(x),hex(y)) for k,v in captures["parent"].items() for when,regs in v.items() for i,(x,y) in
        enumerate(zip(regs,captures["child"][k][when])) if x!=y][:8]))
    for side,ph in phases.items():
        ph["stages"]={k:{key:dict(gpr=digest(struct.pack("<32I",*regs)),sp=regs[2],ra=regs[1]) for key,regs in v.items()} for k,v in captures[side].items()}
    need(workers["parent"]==workers["child"],"Passive hart 3/5 observations changed")
    return dict(schema="w28-pool-setup/v1",scope=SCOPE,pair=sha(HERE/"PAIR.json"),previous=sha(W27/"BOOT.json"),cohorts=rows,phases=phases,
                workers=workers,resident=resident,captures=captures,physical=False,observer_writes=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--inner",action="store_true");ap.add_argument("--write",action="store_true");ap.add_argument("--export",action="store_true")
    ap.add_argument("--root",type=Path,default=ROOT);a=ap.parse_args();need(a.root.resolve()==ROOT,"Wrong checkout")
    if a.inner:print(MARK+json.dumps(inner(),sort_keys=True),flush=True)
    else:
        legacy=cold.old_boot.prev.prior;old=legacy.w22.parent_boot;rt=old.co.project_runtime(ROOT)
        paths=(HERE,W27,W26,p.w26.W25,p.w26.prev.W24,p.w26.prev.outer.W23,legacy.W22,legacy.w22.PARENT,old.LEAVES,old.COLD,old.OBSERVER)
        r=rt.sandbox_run(ROOT,Path(__file__),label="pool-setup-cold",marker=MARK,schema="w28-pool-setup/v1",scope=SCOPE,extra_paths=tuple(x.relative_to(ROOT) for x in paths))
        cap=r.pop("captures");registers=json.dumps(cap,sort_keys=True,separators=(",",":")).encode()
        r["register_capture"]=digest(registers)
        if a.export:
            f=p.CACHE/"cold-registers.json";need(not f.exists() or f.read_bytes()==registers,"Different private register capture")
            if not f.exists():f.write_bytes(registers)
        out=HERE/"BOOT.json";s=json.dumps(r,sort_keys=True,indent=2)+"\n"
        if a.write:out.write_text(s)
        else:need(out.read_text()==s,"Cold setup differs")
        print("Two cold resets: 15 fixed stores, 5 full-register rejoins and passive harts 3/5 verified")
