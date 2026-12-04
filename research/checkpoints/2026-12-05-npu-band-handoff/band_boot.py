"""Observe three checked-loader cold resets and distinguish the actual hart-2 stop from service entry."""
import argparse
from collections import Counter
from contextlib import contextmanager
import json
from pathlib import Path
from unittest.mock import patch

import handoff_pair as base
import forward_pair as full
from handoff_pair import HERE,ROOT,W22,need,get,sha
import buffer_reset as w22
from unicorn import UC_HOOK_CODE
from unicorn import riscv_const as rv

SCOPE="three-loader-resets/closed-worker/normal-cpu-only"
MARK="BAND_RESET_RESULT "


def inner():
    old=w22.parent_boot;co=old.co;rt=co.project_runtime(ROOT);boot=rt.stage_boot_module(ROOT);boot.check_sandbox(ROOT,HERE)
    import reader_boot as rb
    ip=co.scoped(rb,ROOT,boot.INGRESS,"ingress_inputs");prev=co.scoped(rb,ROOT,boot.DELIVERY,"boot_candidate")
    p=ip.parent;peer=prev.raw.composition;_,_,expected=rb.read_reference(ROOT,p);syms,manifest=old.paths(p)
    prior=get(W22/"BOOT.json");w20=get(w22.PARENT/"PAIR.json")
    av,bv=base.views(),full.views();need(av["child"]==bv["parent"] and av["selected"]==bv["selected"],"Disjoint loader publications")
    result={}
    sites={"hart2_entry":0x8400ee0a,"worker":0x8400ec48,"rx_service":0x84009da4,"original_writer":base.FORWARD,
           "source_writer":full.TARGET,"source_publish":base.PUBLISH,"original_publish":base.ORIGINAL}
    for key in ("gate_core2_startup","gate_core2_outer","gate_core2_idle"):
        q,=[s for s in manifest["hooks"] if s["symbol"]==key]
        sites[key]=q["target"];sites[key+"_site"]=q["site"]
    for label,pair in (("w22",av["parent"]),("publisher",av["child"]),("forward",bv["child"])):
        live={};counts=Counter();sequence=[];orig=rb.observers;origin=boot.hooks
        def observers(*args,**kw):
            h,f=orig(*args,**kw);live["h"]=h;return h,f
        @contextmanager
        def hooks(cpu):
            with origin(cpu) as add:
                if cpu is live["h"].cpu and not live.get("installed"):
                    live["installed"]=True
                    for name,pc in sites.items():
                        def at(u,addr,size,_,name=name):
                            h=live["h"].hart
                            if not counts[h,name]:sequence.append([h,name,addr])
                            counts[h,name]+=1
                        add(UC_HOOK_CODE,at,begin=pc,end=pc)
                yield add
        with patch.object(rb,"observers",observers),patch.object(boot,"hooks",hooks):
            row,pop=w22.observe("child",boot,rb,prev,p,peer,w20,{"selected":av["selected"],"child":pair},syms,manifest,expected)
        need(pop==prior["pops"]["child"] and {k:v for k,v in row.items() if k!="pre"}==
             {k:v for k,v in prior["views"]["child"].items() if k!="pre"},"Closed reset/ownership differed")
        need(row["pre"]["code"]["sha256"]==base.digest(pair[0]) and row["pre"]["runtime_data"]["sha256"]==base.digest(pair[1]),"Wrong CPU publication")
        h=live["h"]
        pcs={str(i):context.reg_read(rv.UC_RISCV_REG_PC) for i,context in h.contexts.items()}
        need(len(pcs)==8,"Missing parked hart contexts")
        result[label]=dict(pre=row["pre"],gate=row["gate"],parked_samples=row["closed_samples"],initializers=row["source_calls"],
                           allocated_id_count=row["pops"],descriptor_count=row["descriptor_event_count"],
                           descriptor_events=row["descriptor_events_sha256"],pop_port_trace=pop["normalized"],
                           l2=row["footprint"]["l2_sha256"],terminal_pcs=pcs,
                           observed_sites={key:sum(n for (h,k),n in counts.items() if k==key) for key in sites},
                           first_site_per_hart=sequence)
    common=lambda r:{k:v for k,v in r.items() if k!="pre"}
    need(common(result["w22"])==common(result["publisher"])==common(result["forward"]),"Changed worker gate or reset behavior")
    return dict(schema="w23-band-cold/v1",scope=SCOPE,publisher_pair=sha(HERE/"PAIR.json"),full_pair=sha(HERE/"FULL_PAIR.json"),
                w22_boot=sha(W22/"BOOT.json"),sites=sites,cohorts=result,physical=False,forced_ready=False,observer_writes=False)


if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--inner",action="store_true");p.add_argument("--write",action="store_true")
    p.add_argument("--root",type=Path,default=ROOT);a=p.parse_args();need(a.root.resolve()==ROOT,"Wrong checkout")
    if a.inner:print(MARK+json.dumps(inner(),sort_keys=True),flush=True)
    else:
        old=w22.parent_boot;rt=old.co.project_runtime(ROOT)
        paths=(HERE,W22,w22.PARENT,old.LEAVES,old.COLD,old.OBSERVER)
        out=rt.sandbox_run(ROOT,Path(__file__),label="band-cold",marker=MARK,schema="w23-band-cold/v1",scope=SCOPE,
                           extra_paths=tuple(x.relative_to(ROOT) for x in paths))
        s=json.dumps(out,sort_keys=True,indent=2)+"\n";dst=HERE/"BOOT.json"
        if a.write:dst.write_text(s)
        else:need(dst.read_bytes()==s.encode(),"Different cold capture")
        print("Three fresh, closed, loader-published resets matched; hart-2 terminal PC",hex(out["cohorts"]["forward"]["terminal_pcs"]["2"]))
