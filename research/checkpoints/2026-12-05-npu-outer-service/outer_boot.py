"""Boot the two actual loader publications; do not start or resume a service past its normal gate."""
import argparse
from collections import Counter
from contextlib import contextmanager
import json
from pathlib import Path
from unittest.mock import patch
from unicorn import UC_HOOK_CODE
from unicorn import riscv_const as rv

import outer_pair as pair
from outer_pair import HERE,ROOT,W23,get,need,sha,digest
import band_boot as prior

MARK="W24_OUTER_RESET "
SCOPE="two-loader-resets/normal-cold/no-service-injection"


def inner():
    old=prior.w22.parent_boot;co=old.co;rt=co.project_runtime(ROOT);boot=rt.stage_boot_module(ROOT)
    boot.check_sandbox(ROOT,HERE)
    import reader_boot as rb
    ip=co.scoped(rb,ROOT,boot.INGRESS,"ingress_inputs");prev=co.scoped(rb,ROOT,boot.DELIVERY,"boot_candidate")
    p=ip.parent;peer=prev.raw.composition;_,_,expected=rb.read_reference(ROOT,p);syms,manifest=old.paths(p)
    w23=get(W23/"BOOT.json");original=w23["cohorts"]["forward"];w22=get(prior.W22/"BOOT.json")
    w20=get(prior.w22.PARENT/"PAIR.json");views=pair.views()
    need(views["parent"]==pair.parent.views()["child"],"Different W23 CPU publication")
    sites=dict(w23["sites"],outer_dispatch=pair.DISPATCH,outer_c=pair.BODY)
    result={}
    for label in ("parent","child"):
        live={};visits=Counter();order=[];orig=rb.observers;before=boot.hooks
        def observers(*a,**kw):
            h,f=orig(*a,**kw);live["h"]=h;return h,f
        @contextmanager
        def hooks(cpu):
            with before(cpu) as add:
                if cpu is live["h"].cpu and not live.get("installed"):
                    live["installed"]=True
                    for name,pc in sites.items():
                        def entry(vm,addr,width,_,name=name):
                            key=live["h"].hart,name
                            if not visits[key]:order.append([*key,addr])
                            visits[key]+=1
                        add(UC_HOOK_CODE,entry,begin=pc,end=pc)
                yield add
        with patch.object(rb,"observers",observers),patch.object(boot,"hooks",hooks):
            row,pop=prior.w22.observe("child",boot,rb,prev,p,peer,w20,{"selected":views["selected"],"child":views[label]},
                                      syms,manifest,expected)
        need(pop==w22["pops"]["child"] and {k:v for k,v in row.items() if k!="pre"}==
             {k:v for k,v in w22["views"]["child"].items() if k!="pre"},"Reset ownership diverged")
        need((row["pre"]["code"]["sha256"],row["pre"]["runtime_data"]["sha256"])==tuple(map(digest,views[label])),
             "Wrong loader publication in CPU memory")
        h=live["h"];counts={k:sum(n for (_,site),n in visits.items() if site==k) for k in sites}
        entry=dict(pre=row["pre"],gate=row["gate"],parked_samples=row["closed_samples"],initializers=row["source_calls"],
                   allocated_id_count=row["pops"],descriptor_count=row["descriptor_event_count"],descriptor_events=row["descriptor_events_sha256"],
                   pop_port_trace=pop["normalized"],l2=row["footprint"]["l2_sha256"],
                   terminal_pcs={str(i):ctx.reg_read(rv.UC_RISCV_REG_PC) for i,ctx in h.contexts.items()},
                   observed_sites=counts,first_site_per_hart=order)
        need(not counts["outer_c"] and not counts["outer_dispatch"],"New service entered during cold boot")
        compare=dict(entry,observed_sites={k:counts[k] for k in w23["sites"]},pre=original["pre"])
        need(compare==original,"Departure from previously measured W23 closed state")
        if label=="parent":need(entry["pre"]==original["pre"],"Wrong direct predecessor")
        result[label]=entry
    return dict(schema="w24-outer-cold/v1",scope=SCOPE,pair=sha(HERE/"PAIR.json"),previous=sha(W23/"BOOT.json"),sites=sites,
                cohorts=result,observer_writes=False,forced_ready=False,physical=False)


if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--inner",action="store_true");p.add_argument("--write",action="store_true")
    p.add_argument("--root",type=Path,default=ROOT);a=p.parse_args();need(a.root.resolve()==ROOT,"Wrong checkout")
    if a.inner:print(MARK+json.dumps(inner(),sort_keys=True),flush=True)
    else:
        old=prior.w22.parent_boot;rt=old.co.project_runtime(ROOT)
        paths=(HERE,W23,prior.W22,prior.w22.PARENT,old.LEAVES,old.COLD,old.OBSERVER)
        result=rt.sandbox_run(ROOT,Path(__file__),label="outer-cold",marker=MARK,schema="w24-outer-cold/v1",scope=SCOPE,
                              extra_paths=tuple(x.relative_to(ROOT) for x in paths))
        s=json.dumps(result,sort_keys=True,indent=2)+"\n";dest=HERE/"BOOT.json"
        if a.write:dest.write_text(s)
        else:need(dest.read_text()==s,"Cold evidence changed")
        print("Both fresh checked-loader resets matched W23; no outer service entry")
