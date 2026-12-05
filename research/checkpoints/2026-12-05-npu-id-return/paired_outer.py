"""Re-run both integrated outer services, checking the real traces rather than the conditional put callsite."""
import argparse
import json
import return_pair as p
from return_pair import HERE,W24,get,need,sha,digest
import outer_run as w


class Observed(w.Runtime):
    def __init__(self,*args):
        super().__init__(*args);self.put_counts={n:0 for n in (p.PUBLIC,p.SITE,p.SELECT,p.BODY)}
    def code(self,vm,pc,size,arg):
        if pc in self.put_counts:self.put_counts[pc]+=1
        return super().code(vm,pc,size,arg)


def run():
    raw=p.views();hist=get(W24/"SERVICE.json");need(hist["child"]==digest(raw["parent"][0]),"Not the W24 source service")
    footprint=get(W24/"PAIR.json")["build"]["sections"][".outer_text"]["bytes"];rows={}
    for tag,c in w.scenes().items():
        s=c.fixture;initial=w.setup(c);prior=hist["cases"][tag];by={}
        for side in ("parent","child"):
            machine=Observed(raw[side][0],True,c,initial,footprint).run();need(not machine.error,"Outer service did not return: "+str(machine.error))
            events=[e for e,_ in machine.events];state={k:digest(b) for k,b in machine.final.items()}
            if tag in w.f.SCENES:
                expected,final=w.f.oracle(s,initial)
                need([e for e in events if e[0] not in ("r","barrier")]==expected and final==machine.final,"Store or whole-memory oracle mismatch")
            observed=dict(ordered=w.n.hash_events(events),event_count=len(events),state=state,returned=machine.result,
                          entries=machine.flow,calls=[list(x) for x in sorted(set(machine.seen_calls))],
                          profile={k:{str(z):machine.profile[k,z] for z in (2,4)} for k in sorted({k for k,z in machine.profile})},
                          stack_output=machine.band_ptr,empty_delay_stores=len(machine.delay_stores),
                          publications=[list(x) for x in machine.submitted],observed_puts=sum(machine.put_counts.values()))
            need(all(observed[k]==prior[k] for k in ("ordered","event_count","state","returned","empty_delay_stores","publications")) and
                 all(observed[k]==prior[k]["child"] for k in ("entries","calls","profile","stack_output")) and not observed["observed_puts"],
                 "Difference from W24 child at public service "+tag)
            by[side]=(observed,events,machine.final)
        need(by["parent"]==by["child"],"Public service did not match on complete external history")
        obs=by["child"][0]
        rows[tag]=dict(ordered=obs["ordered"],events=obs["event_count"],memory=w.n.hash_events(obs["state"]),returned=obs["returned"],
                       calls=obs["calls"],put_entries=obs["observed_puts"],matched_independent_store_oracle=tag in w.f.SCENES)
    return dict(pair=sha(HERE/"PAIR.json"),baseline=sha(W24/"SERVICE.json"),parent=digest(raw["parent"][0]),child=digest(raw["child"][0]),
                cases=rows,entry="normal RV32 caller through the original public outer entry",physical=False,modeled_callees=[],irq_synthesized=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");a=ap.parse_args()
    r=run();s=json.dumps(r,sort_keys=True,indent=2)+"\n";out=HERE/"CONTINUITY.json"
    if a.write:out.write_text(s)
    else:need(out.read_text()==s,"W24/W25 service continuity changed")
    print(len(r["cases"]),"fresh public outer service calls on both images; zero nested put entries")
