"""Observe the ordinary put on both loader-published cold starts without moving any hart past admission."""
import argparse
from collections import Counter
from contextlib import contextmanager
import json
from pathlib import Path
from unittest.mock import patch
from unicorn import UC_HOOK_CODE
from unicorn import riscv_const as rv
import return_pair as p
from return_pair import HERE,ROOT,W24,need,get,digest,sha
import outer_boot as prev

MARK="W25_RETURN_RESET "
SCOPE="two-loader-resets/normal-cold/no-service-injection"


def inner():
    prior=prev.prior
    old=prior.w22.parent_boot;co=old.co;rt=co.project_runtime(ROOT);boot=rt.stage_boot_module(ROOT);boot.check_sandbox(ROOT,HERE)
    import reader_boot as rb
    ip=co.scoped(rb,ROOT,boot.INGRESS,"ingress_inputs");stage=co.scoped(rb,ROOT,boot.DELIVERY,"boot_candidate")
    peer=stage.raw.composition;inp=ip.parent;_,_,expect=rb.read_reference(ROOT,inp);syms,manifest=old.paths(inp)
    recorded=get(W24/"BOOT.json");baseline=recorded["cohorts"]["child"];w22=get(prior.W22/"BOOT.json");w20=get(prior.w22.PARENT/"PAIR.json")
    imgs=p.views();need(imgs["parent"]==p.outer.views()["child"],"Wrong direct parent publication")
    sites=dict(recorded["sites"],id_return_public=p.PUBLIC,id_return_patch=p.SITE,id_return_epilogue=p.EPILOGUE,
               native_acquire=p.ACQUIRE,native_release=p.RELEASE,hart_id_leaf=p.HARTID,id_return_window={"base":p.SELECT,"bytes":p.END-p.SELECT})
    results={}
    for side in ("parent","child"):
        found={};visits=Counter();first=[];make=rb.observers;install=boot.hooks
        def observers(*a,**kw):
            h,f=make(*a,**kw);found["h"]=h;return h,f
        @contextmanager
        def hooks(cpu):
            with install(cpu) as add:
                if cpu is found["h"].cpu and not found.get("attached"):
                    found["attached"]=True
                    for name,pc in sites.items():
                        def probe(vm,addr,n,_,name=name):
                            key=found["h"].hart,name
                            if not visits[key]:first.append([*key,addr])
                            visits[key]+=1
                        lo,hi=(pc["base"],pc["base"]+pc["bytes"]-1) if isinstance(pc,dict) else (pc,pc)
                        add(UC_HOOK_CODE,probe,begin=lo,end=hi)
                yield add
        with patch.object(rb,"observers",observers),patch.object(boot,"hooks",hooks):
            row,counts=prior.w22.observe("child",boot,rb,stage,inp,peer,w20,{"selected":imgs["selected"],"child":imgs[side]},
                                         syms,manifest,expect)
        need(counts==w22["pops"]["child"] and {k:v for k,v in row.items() if k!="pre"}==
             {k:v for k,v in w22["views"]["child"].items() if k!="pre"},"Startup effects did not match inherited full baseline")
        need((row["pre"]["code"]["sha256"],row["pre"]["runtime_data"]["sha256"])==tuple(map(digest,imgs[side])),"Wrong code/data at reset")
        result=dict(pre=row["pre"],gate=row["gate"],parked_samples=row["closed_samples"],initializers=row["source_calls"],
                    allocated_id_count=row["pops"],descriptor_count=row["descriptor_event_count"],descriptor_events=row["descriptor_events_sha256"],
                    pop_port_trace=counts["normalized"],l2=row["footprint"]["l2_sha256"],
                    terminal_pcs={str(i):x.reg_read(rv.UC_RISCV_REG_PC) for i,x in found["h"].contexts.items()},
                    observed_sites={k:sum(n for (_,s),n in visits.items() if s==k) for k in sites},first_site_per_hart=first)
        subset=dict(result,pre=baseline["pre"],observed_sites={k:result["observed_sites"][k] for k in recorded["sites"]},
                    first_site_per_hart=[z for z in first if z[1] in recorded["sites"]])
        need(subset==baseline and (side!="parent" or result["pre"]==baseline["pre"]),"Existing cold observations changed")
        result["site_counts_per_hart"]={str(i):{k:visits[i,k] for k in sites} for i in range(8)}
        results[side]=result
    return dict(schema="w25-id-return-cold/v1",scope=SCOPE,pair=sha(HERE/"PAIR.json"),previous=sha(W24/"BOOT.json"),cohorts=results,sites=sites,
                forced_ready=False,observer_writes=False,physical=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--inner",action="store_true");ap.add_argument("--write",action="store_true")
    ap.add_argument("--root",type=Path,default=ROOT);a=ap.parse_args();need(a.root.resolve()==ROOT,"Wrong checkout")
    if a.inner:print(MARK+json.dumps(inner(),sort_keys=True),flush=True)
    else:
        prior=prev.prior;old=prior.w22.parent_boot;rt=old.co.project_runtime(ROOT)
        paths=(HERE,W24,p.outer.W23,prior.W22,prior.w22.PARENT,old.LEAVES,old.COLD,old.OBSERVER)
        r=rt.sandbox_run(ROOT,Path(__file__),label="return-cold",marker=MARK,schema="w25-id-return-cold/v1",scope=SCOPE,
                         extra_paths=tuple(x.relative_to(ROOT) for x in paths))
        s=json.dumps(r,sort_keys=True,indent=2)+"\n";out=HERE/"BOOT.json"
        if a.write:out.write_text(s)
        else:need(s==out.read_text(),"Different ID-return cold evidence")
        print("Two fresh resets matched W24; put entry counts:",{k:v["observed_sites"]["id_return_public"] for k,v in r["cohorts"].items()})
