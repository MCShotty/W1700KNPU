"""Repeat the separately identified nominal full reset on both loader-published generations."""
import argparse
import json
from pathlib import Path
from unicorn import UC_HOOK_CODE
import scalar_pair as p
from scalar_pair import HERE,W29,ROOT,get,sha,need
import cold_parity as old

MARK="W30_COLD "
SCOPE="fixture-driven-nominal-only/checked-W29-W30/closed-eight-harts"

def inner():
    sy=get(HERE/"PAIR.json")["build"]["symbols"];hits={"parent":[],"child":[]}
    def subscribe(side,cpu,add,hart):
        for leaf in p.LEAVES:
            pc=sy["w30_"+leaf]["pc"]
            def observe(vm,at,n,_,leaf=leaf):hits[side].append([hart(),"w30_"+leaf])
            add(UC_HOOK_CODE,observe,begin=pc,end=pc)
    r=old.inner(images=p.views(),parent_has_readers=True,observe_extra=subscribe);rows=r["cohorts"];prior=get(W29/"BOOT.json")["cohorts"]["child"]
    need(hits["parent"]==[] and hits["child"]==[[0,"w30_band_line"],[0,"w30_flag_store"]]+[[0,"w30_flag_read"]]*3,"Wrong fixed scalar visits on full reset")
    published=get(HERE/"PAIR.json")["loader"]["rows"]["candidate"]
    for k,row in rows.items():
        need({n:v for n,v in row.items() if n!="pre"}=={n:v for n,v in prior.items() if n!="pre"},"Not the unchanged nominal W29 result")
        ref=published if k=="child" else get(W29/"PAIR.json")["loader"]["rows"]["candidate"]
        need((row["pre"]["code"]["sha256"],row["pre"]["runtime_data"]["sha256"])==(ref["copied"],ref["runtime_data"]),"Wrong loader generation")
        row["inherited_source"]=row.pop("source");row["source"]=hits[k]
    return dict(schema="w30-nominal-cold/v1",scope=SCOPE,cohorts=rows,previous=sha(W29/"BOOT.json"),pair=sha(HERE/"PAIR.json"),fixture_producer=True,denial_cases_run=False,forced_ready=False,physical=False)

if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--inner",action="store_true");ap.add_argument("--write",action="store_true");ap.add_argument("--root",type=Path,default=ROOT);a=ap.parse_args()
    need(a.root.resolve()==ROOT,"Wrong root")
    if a.inner:print(MARK+json.dumps(inner(),sort_keys=True),flush=True)
    else:
        leg=old.b.cold.old_boot.prev.prior;ancestor=leg.w22.parent_boot;rt=ancestor.co.project_runtime(ROOT)
        paths=(HERE,W29,p.prev.W28,p.prev.prev.W27,p.prev.prev.W26,p.prev.prev.w26.W25,p.prev.prev.w26.prev.W24,p.prev.prev.w26.prev.outer.W23,leg.W22,leg.w22.PARENT,ancestor.LEAVES,ancestor.COLD,ancestor.OBSERVER)
        r=rt.sandbox_run(ROOT,Path(__file__),label="scalar-cold",marker=MARK,schema="w30-nominal-cold/v1",scope=SCOPE,extra_paths=tuple(v.relative_to(ROOT) for v in paths))
        f=HERE/"BOOT.json";s=json.dumps(r,sort_keys=True,indent=2)+"\n"
        if a.write:f.write_text(s)
        else:need(f.read_text()==s,"Different complete nominal reset")
        print("Both nominal resets matched the W29 full reset; five scalar C calls on W30")
