"""Check real W22 protocol events with the independent typed checker; do not invent native PCs for C code."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import service_run as svc
from band_workers import box
from handoff_pair import HERE,BASE,need,sha,digest,get
from waiting import Schedule

# Statistics and book-keeping are outside this checker's protocol. All other watched memory events are passed through.
COUNTER_SITES={
    0x9e56:("r","stats_ptr"),0x9e60:("r","attempt"),0x9e66:("w","attempt"),
    0x4c76:("r","pop_ptr"),0x4cb6:("r","pop_empty"),0x4cba:("w","pop_empty"),
    0x9f18:("r","stats_ptr"),0x9f22:("r","total"),0x9f28:("r","ring_empty"),0x9f30:("w","ring_empty"),0x9f3a:("w","total"),
    0x4c80:("r","pop_count"),0x4c84:("w","pop_count"),0x4c8a:("r","pop_ok"),0x4c8e:("w","pop_ok")}


def project(raw,ring,end):
    ignored=0;rows=[]
    addresses={"stats_ptr":svc.STAT_PTR[ring],"pop_ptr":svc.STAT_PTR[2],"attempt":svc.STATS[ring]+0x104,
               "pop_empty":svc.STATS[2]+0x54,"ring_empty":svc.STATS[ring]+0x54,"total":svc.RAM+0x46d4,
               "pop_count":svc.GP+0x7f0,"pop_ok":svc.STATS[2]+0x50}
    for ix,(op,pc,*f) in enumerate(raw):
        if op in ("r","w") and pc-BASE in COUNTER_SITES:
            direction,field=COUNTER_SITES[pc-BASE]
            need(direction==op and addresses[field]==f[0] and f[1]==4,"Unknown statistics access");ignored+=1;continue
        if op=="entry":r=dict(kind=op,args=f[0])
        elif op=="call":r=dict(kind=op,target=f[0],args=f[1])
        elif op=="return":r=dict(kind=op,target=f[0],a0=None if pc in (0x8400f1ca,0x8400f1d2,0x8400f1e8) else f[1])
        else:
            need(op in ("r","w"),"Unknown CPU event")
            r=dict(kind="load" if op=="r" else "store",address=f[0],width=f[1],value=f[2])
        rows.append(dict(**r,cpu=svc.HART,pc=pc,seq=ix+1))
    return dict(format="band-chronology/1",context=dict(cpu=svc.HART,gp=svc.GP,sp=svc.SP,link=svc.END),events=rows,end=end),ignored


def run():
    image=svc.images()["w22"];traces={};provenance={};service=get(HERE/"SERVICE.json")
    for scene,spec in svc.SCENES.items():
        raw=[]
        r=svc.run_case(image,"w22",scene,observer=raw.extend)
        need(r==service["cases"][scene],"Historical service rerun mismatch")
        doc,ignore=project(raw,spec[0],dict(kind="returned"))
        traces[scene]=doc
        provenance[scene]=dict(external_effects=r["ordered"],ignored_statistics=ignore,events=len(doc["events"]),
                               trace=digest(json.dumps(doc,sort_keys=True,separators=(",",":")).encode()))
    role,=(HERE/"workers").glob("11-*")
    with TemporaryDirectory(dir="/dev/shm") as t:
        td=Path(t);(td/"cases.json").write_text(json.dumps(traces))
        script="""from dataclasses import asdict
import json
from chronology import check,parse_trace
docs=json.load(open('/out/cases.json'));result={}
for k,d in docs.items():
 try:
  r=asdict(check(parse_trace(d)))
 except ValueError as e:raise ValueError(f'{k}: {e}') from e
 result[k]={a:v for a,v in r.items() if a not in ('band_progress','rx_publications','band_publications')}
 for name in ('rx_publications','band_publications'):result[k][name]=r[name]
print(json.dumps(result))
"""
        results=json.loads(box(HERE,role,td,["python3","-B","-c",script]))
    for k,r in results.items():
        need(r["outcome"]=="returned" and r["cpu_return"]==service["cases"][k]["returned"] and r["peer_completion"]=="not-assessed","False completion claim")
    return dict(service=sha(HERE/"SERVICE.json"),checker=sha(role/"chronology.py"),cpu_image=digest(image),provenance=provenance,
                results=results,physical=False,scope="Actual original-PC projection on W22. The separate three-image external-effects comparison covers the relocated C bodies without assigning them fictional PCs.")


if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--write",action="store_true");a=p.parse_args()
    x=run();s=json.dumps(x,sort_keys=True,indent=2)+"\n";f=HERE/"CHRONOLOGY.json"
    if a.write:f.write_text(s)
    else:need(f.read_bytes()==s.encode(),"Different typed CPU histories")
    print(len(x["results"]),"original-PC service histories checked independently with actual stores, readbacks, calls and returns")
