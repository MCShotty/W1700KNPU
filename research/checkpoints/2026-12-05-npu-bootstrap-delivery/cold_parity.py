"""Separate nominal-only full reset. The six requests here are explicitly the old fixed-fixture producer."""
import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import struct
from types import SimpleNamespace
from unittest.mock import patch
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ
import delivery_pair as p
from delivery_pair import HERE,ROOT,W28,get,need,sha,digest
import setup_boot as b
from loop_trace import X,PC,LoopTrace
import work_trace as wt

MARK="W29_COLD "
SCOPE="nominal-fixture-full-reset/checked-W28-W29/no-denied-requests"


def nominal(stage,h,paths,prior,peer,plan,identity,sites,poll):
    h.check_hooks();h.hart=0;h.cpu.context_restore(h.fresh)
    pc=h.reset();need(pc==p.prev.w26.DELAY and bytes(h.cpu.mem_read(prior.BOOT+32,48))==plan,"Missing normal reset publication")
    version=h.message([0x30,10,0]);need(version["flags"]==7 and version["words"][2]==0x457,"Wrong version")
    host=peer.control.Host(paths);need(peer.control.exchange(host,h)[0]==peer.control.ACCEPTED,"Normal discovery failed")
    setup=peer.boot.setup(h,run_clear=True);peer.control.advance(host,h);h.finish_coordinator()
    workers=[h.worker(1),h.worker(2)]
    worker,tr=stage.trace_worker(h,sites,poll,prior.STATE,prior.ADM+4);workers+=[worker]+[h.worker(k) for k in range(4,8)]
    h.on_core0()
    def sample():return dict(parked=[h.get32(prior.STATE+20+4*k) for k in range(8)],admission=h.get32(prior.ADM+4))
    samples=[sample()];need(peer.control.exchange(host,h)[0]==peer.control.ACCEPTED,"Park observation query failed");samples.append(sample())
    return dict(workers=workers,setup=setup,parked=samples[0]["parked"],version_before_discover=version),dict(hart=0,reset_pc=hex(pc),discovered=True,queried=True),tr,samples


def inner(*,images=None,parent_has_readers=False,observe_extra=None):
    w22=b.cold.old_boot.prev.prior.w22;old=w22.parent_boot;rt=old.co.project_runtime(ROOT);stage=rt.stage_boot_module(ROOT);stage.check_sandbox(ROOT,HERE)
    import reader_boot as rb
    imp=old.co.scoped(rb,ROOT,stage.INGRESS,"ingress_inputs");parent=imp.parent;prior=old.co.scoped(rb,ROOT,stage.DELIVERY,"boot_candidate");peer=prior.raw.composition
    _,_,expected=rb.read_reference(ROOT,parent);symbols,manifest=old.paths(parent);w20=get(w22.PARENT/"PAIR.json")
    ims=p.views() if images is None else images;comp=ims["selected"];oldb=get(W28/"BOOT.json");ref=oldb["cohorts"]["child"]
    pair=get(HERE/"PAIR.json")["build"];w28sy=get(W28/"PAIR.json")["build"]["symbols"];fills=get(p.prev.W26/"PAIR.json")["build"]["symbols"]
    rows={}
    for side in ("parent","child"):
        view=lambda x:SimpleNamespace(code=x[0],data=x[1]);views={"selected":view(comp),"startup":view(ims[side])}
        state={};make=rb.observers;install=stage.hooks;limit=[];active=False;source=[]
        def observers(*args,**kwargs):
            h,files=make(*args,**kwargs);state["h"]=h;return h,files
        @contextmanager
        def hooks(cpu):
            nonlocal active
            with install(cpu) as add:
                if cpu is state["h"].cpu and "watch" not in state:
                    hart=lambda:state["h"].hart
                    if observe_extra is not None:observe_extra(side,cpu,add,hart)
                    def begin(vm,pc,n,_):
                        nonlocal active
                        if hart()==0:active=True
                    def end(vm,pc,n,_):
                        nonlocal active
                        if hart()==0:active=False
                    add(UC_HOOK_CODE,begin,begin=p.prev.INIT,end=p.prev.INIT);add(UC_HOOK_CODE,end,begin=0x84000170,end=0x84000170)
                    # Both W28 and W29 contain the compiled W28 setup bodies.
                    state["watch"]=b.phase_probe("child",ims[side][0],cpu,add,hart,w28sy)
                    state["workers"]=wt.install(ims[side][0],cpu,add,hart)
                    state["trace"]=LoopTrace(cpu,add,fills,True,("small","regular","zero"),lambda:active and hart()==0)
                    def cap(vm,op,a,n,val,_):
                        need(n==4,"Different limit width")
                        limit.append([hart(),vm.reg_read(PC),int.from_bytes(vm.mem_read(a,n),"little")])
                    add(UC_HOOK_MEM_READ,cap,begin=0x3e900bc0,end=0x3e900bc3)
                    for name in ("w29_read_byte","w29_read_word"):
                        pc=pair["symbols"][name]["pc"]
                        def seen(vm,pc,n,_,name=name):source.append([hart(),name])
                        add(UC_HOOK_CODE,seen,begin=pc,end=pc)
                yield add
        with patch.object(rb,"observers",observers),patch.object(stage,"hooks",hooks),patch.object(stage,"native_boot",lambda *args:nominal(stage,*args)),patch.object(old,"POP",w22.TARGET):
            row=old.run_view("final","startup",stage,rb,prior,parent,peer,w20,views,symbols,manifest,expected,nominal_only=True)
        ph=state["watch"]();regs=ph.pop("stages")
        ph["stages"]={k:{when:dict(gpr=digest(struct.pack("<32I",*g)),sp=g[2],ra=g[1]) for when,g in v.items()} for k,v in regs.items()}
        need(ph==oldb["phases"]["child"],"W28 setup registers or 15 stores changed")
        tr=state["trace"];need(tr.rows==ref["initializer"]["loops"] and tr.sources==ref["initializer"]["sources"],"W26 ordered fills or source links changed")
        need(len(limit)==2048 and set(tuple(x) for x in limit)=={(0,0x8405703a,0x7000)},"Regular allocations did not read the same limit")
        terminals={str(i):c.reg_read(PC) for i,c in state["h"].contexts.items()};need(terminals==ref["terminal_pcs"],"Different parked contexts")
        wr={str(h):v.result(terminals[str(h)]) for h,v in state["workers"].items()};need(wr==oldb["workers"]["child"],"Original worker lifecycle changed")
        reference=get(p.prev.W26/"BOOT.json")["cohorts"]["child"]
        need((row["pops"],row["descriptor_event_count"],row["descriptor_events_sha256"],row["footprint"]["l2_sha256"],row["source_calls"])==
             (2048,8192,reference["descriptor_events"],reference["l2"],reference["initializers"]),"Different coupled RX result")
        need(source==([[0,"w29_read_byte"],*[[0,"w29_read_word"]]*4,[0,"w29_read_byte"]] if side=="child" or parent_has_readers else []),"Extra or missing W29 read")
        rows[side]=dict(pre=row["pre"],ids=row["pops"],id_order=row["popped_ids_sha256"],descriptor_events=row["descriptor_event_count"],
              descriptor_hash=row["descriptor_events_sha256"],l2_hash=row["footprint"]["l2_sha256"],samples=row["closed_samples"],terminal=terminals,
              fields=b.norm(ph),fills=b.norm(tr.rows),workers=b.norm(wr),source=source,limit_reads=len(limit),nominal_events=row["events"])
    x,y=rows.values();need({k:v for k,v in x.items() if k not in ("pre","source")}=={k:v for k,v in y.items() if k not in ("pre","source")},"Nominal A/B diverged")
    return dict(schema="w29-nominal-cold/v1",scope=SCOPE,pair=sha(HERE/"PAIR.json"),previous=sha(W28/"BOOT.json"),cohorts=rows,
                fixture_producer=True,denial_cases_run=False,forced_ready=False,physical=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--inner",action="store_true");ap.add_argument("--write",action="store_true");ap.add_argument("--root",type=Path,default=ROOT)
    a=ap.parse_args();need(a.root.resolve()==ROOT,"Wrong root")
    if a.inner:print(MARK+json.dumps(inner(),sort_keys=True),flush=True)
    else:
        leg=b.cold.old_boot.prev.prior;old=leg.w22.parent_boot;rt=old.co.project_runtime(ROOT)
        paths=(HERE,W28,p.prev.W27,p.prev.W26,p.prev.w26.W25,p.prev.w26.prev.W24,p.prev.w26.prev.outer.W23,leg.W22,leg.w22.PARENT,old.LEAVES,old.COLD,old.OBSERVER)
        r=rt.sandbox_run(ROOT,Path(__file__),label="delivery-cold",marker=MARK,schema="w29-nominal-cold/v1",scope=SCOPE,extra_paths=tuple(v.relative_to(ROOT) for v in paths))
        s=json.dumps(r,sort_keys=True,indent=2)+"\n";f=HERE/"BOOT.json"
        if a.write:f.write_text(s)
        else:need(f.read_text()==s,"Different normal-only cold reset")
        print("Nominal closed resets verified; 6 callback source reads on W29, no extra denial requests")
