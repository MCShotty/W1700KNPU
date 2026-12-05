"""Observe actual calls without changing a register or scheduling the peripheral on cold reset."""
import argparse
from collections import Counter
import json
from pathlib import Path
from unicorn import UC_HOOK_CODE
import secondary_pair as p
from secondary_pair import HERE,ROOT,W26,need,get,sha
import pool_boot as cold
from loop_trace import X
MARK="W27_COLD "
SCOPE="two-fresh-checked-resets/passive-secondary-public-edges"


def inner():
    images=p.views();observed={};edges=get(HERE/"CALLERS.json")["edges"];record=get(W26/"BOOT.json")
    sites={f"edge-{r['pc']:08x}":r["pc"] for r in edges}
    sites.update({f"caller-{r['owner']:08x}":r["owner"] for r in edges})
    sites.update(secondary_put=p.PUBLIC,secondary_pop=p.POP,secondary_C=p.BODY,secondary_select=p.SELECT)
    def install(side,cpu,add,hart):
        seen=Counter();first=[]
        for label,pc in sites.items():
            def hit(vm,pc,n,_,label=label):
                key=hart(),label
                if not seen[key]:first.append([*key,pc,vm.reg_read(X[1])])
                seen[key]+=1
            add(UC_HOOK_CODE,hit,begin=pc,end=pc)
        observed[side]=(seen,first)
    r=cold.inner(descendants=images,watch=install);c=get(W26/"CAPACITY.json");views={}
    for side,x in r["cohorts"].items():
        baseline=record["cohorts"]["child"]
        need(dict(x,pre=baseline["pre"])==baseline and r["initializer"][side]==record["initializer"]["child"] and
             r["capacity"][side]==c["cohorts"]["child"],"W26 cold effects, caller ABI or limit changed")
        counts,first=observed[side]
        views[side]=dict(pre=x["pre"],allocated_ids=x["allocated_id_count"],descriptor_effects=x["descriptor_count"],park=x["parked_samples"][-1],
                         inherited_cohort=sha_normalized({k:v for k,v in x.items() if k!="pre"}),
                         builder=sha_normalized(r["initializer"][side]),capacity=sha_normalized(r["capacity"][side]),
                         visits={k:sum(counts[h,k] for h in range(8)) for k in sites},first=first)
    need(views["parent"]["visits"]==views["child"]["visits"] and views["parent"]["first"]==views["child"]["first"],"Public reachability changed")
    return dict(schema="w27-secondary-cold/v1",scope=SCOPE,pair=sha(HERE/"PAIR.json"),previous=sha(W26/"BOOT.json"),
                caller_evidence=sha(HERE/"CALLERS.json"),sites=sites,cohorts=views,observer_writes=False,physical=False)


def sha_normalized(v):return p.digest(json.dumps(v,sort_keys=True,separators=(",",":")).encode())


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--inner",action="store_true");ap.add_argument("--write",action="store_true")
    ap.add_argument("--root",type=Path,default=ROOT);a=ap.parse_args();need(a.root.resolve()==ROOT,"Wrong checkout")
    if a.inner:print(MARK+json.dumps(inner(),sort_keys=True),flush=True)
    else:
        legacy=cold.old_boot.prev.prior;old=legacy.w22.parent_boot;rt=old.co.project_runtime(ROOT)
        paths=(HERE,W26,p.w26.W25,p.w26.prev.W24,p.w26.prev.outer.W23,legacy.W22,legacy.w22.PARENT,old.LEAVES,old.COLD,old.OBSERVER)
        r=rt.sandbox_run(ROOT,Path(__file__),label="secondary-cold",marker=MARK,schema="w27-secondary-cold/v1",scope=SCOPE,
                         extra_paths=tuple(x.relative_to(ROOT) for x in paths))
        out=HERE/"BOOT.json";s=json.dumps(r,sort_keys=True,indent=2)+"\n"
        if a.write:out.write_text(s)
        else:need(out.read_text()==s,"Cold observations differ")
        print("Two fresh resets; secondary public put/pop visits:",[(r["cohorts"][k]["visits"]["secondary_put"],r["cohorts"][k]["visits"]["secondary_pop"]) for k in ("parent","child")])
