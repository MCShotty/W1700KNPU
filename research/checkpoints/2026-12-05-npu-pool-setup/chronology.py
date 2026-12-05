"""Independently order the few observed transfer events in each cold worker, without changing guest state."""
import argparse
import json
from pathlib import Path
from unicorn import UC_HOOK_CODE,UC_HOOK_BLOCK
import setup_pair as p
from setup_pair import HERE,ROOT,W27,W26,BASE,need,sha,get,digest
import setup_boot as boot
import work_trace as wt
from return_run import X,transfer
MARK="W28_CHRONO "
SCOPE="normal-cold/positive-transfer-chronology"


def inner():
    views=p.views();ref=get(HERE/"BOOT.json");rows={}
    def watch(side,cpu,add,hart):
        code=views[side][0];d={str(h):[] for h in wt.WORK};rows[side]=d;pending={h:False for h in wt.WORK}
        reg=lambda i:cpu.reg_read(X[i])&0xffffffff
        for h,(lo,hi,link) in wt.WORK.items():
            z=ref["workers"][side][str(h)];edge,=z["outgoing"];site=wt.PARK_LINK[h]-4;arr=z["park_call"][0][2]
            def bind(pc,kind,h=h,d=d):
                def hit(vm,pc,n,_):
                    if hart()!=h:return
                    d[str(h)].append([kind,pc,reg(1)])
                    if kind=="inner-call":pending[h]=True
                add(UC_HOOK_CODE,hit,begin=pc,end=pc)
            bind(link-4,"outer-call");bind(lo,"outer-entry");bind(edge["pc"],"worker-jump");bind(edge["target"],"worker-target");bind(site,"inner-call")
            bind(wt.PARK_LINK[h],"inner-link");bind(link,"outer-link")
            def returning(vm,pc,n,_,h=h,d=d):
                if hart()!=h:return
                word=int.from_bytes(code[pc-BASE:pc-BASE+n],"little");tr=transfer(pc,word,n,reg)
                if tr and tr.ret and tr.target==wt.PARK_LINK[h]:d[str(h)].append(["guest-ret",pc,tr.target])
            # Only record a decoded return to the witnessed link; no admission predicate or device input is sampled.
            add(UC_HOOK_CODE,returning,begin=arr,end=arr+127)
        def block(vm,pc,n,_):
            h=hart()
            if h not in pending or pc!=wt.PARK:return
            tag="inner-block" if pending[h] else "other-block"
            d[str(h)].append([tag,pc,reg(1)]);pending[h]=False
        add(UC_HOOK_BLOCK,block,begin=BASE,end=BASE+len(code)-1)
    rerun=boot.inner(extra_watch=watch);raw=rerun.pop("captures");rerun["register_capture"]=digest(json.dumps(raw,sort_keys=True,separators=(",",":")).encode())
    need(rerun==ref,"Adding a passive probe changed the full recorded reset")
    need(rows["parent"]==rows["child"],"Different transfer chronology")
    for h,ls in rows["child"].items():
        tags=[x[0] for x in ls if x[0]!="other-block"];observed=ref["workers"]["child"][h]
        need(tags[:4]==["outer-call","outer-entry","worker-jump","worker-target"] and "outer-link" not in tags,"Unexpected public lifecycle: "+str(tags))
        need(tags.count("inner-call")==len(observed["park_call"]) and tags.count("inner-block")==len(observed["park_entry"]) and
             tags.count("inner-link")==len(observed["park_link_visits"]),"Different confirmed inner lifecycle: "+str(tags))
        need(tags.index("inner-block")<tags.index("inner-link")<len(tags)-1 and tags[-2:]==["inner-call","inner-block"],"Different last observed boundary: "+str(tags))
    return dict(schema="w28-worker-chronology/v1",scope=SCOPE,boot=sha(HERE/"BOOT.json"),pair=sha(HERE/"PAIR.json"),cohorts=rows,
                physical=False,observer_writes=False,registration_observed=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");ap.add_argument("--inner",action="store_true");ap.add_argument("--root",type=Path,default=ROOT)
    a=ap.parse_args();need(a.root.resolve()==ROOT,"Wrong repository")
    if a.inner:print(MARK+json.dumps(inner(),sort_keys=True),flush=True)
    else:
        c=boot.cold.old_boot.prev.prior;old=c.w22.parent_boot;rt=old.co.project_runtime(ROOT)
        paths=(HERE,W27,W26,p.w26.W25,p.w26.prev.W24,p.w26.prev.outer.W23,c.W22,c.w22.PARENT,old.LEAVES,old.COLD,old.OBSERVER)
        r=rt.sandbox_run(ROOT,Path(__file__),label="pool-worker-chrono",marker=MARK,schema="w28-worker-chronology/v1",scope=SCOPE,extra_paths=tuple(k.relative_to(ROOT) for k in paths))
        out=HERE/"CHRONOLOGY.json";s=json.dumps(r,sort_keys=True,indent=2)+"\n"
        if a.write:out.write_text(s)
        else:need(out.read_text()==s,"Different worker chronology")
        print({h:[row[0] for row in seq] for h,seq in r["cohorts"]["child"].items()})
