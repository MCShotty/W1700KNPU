"""Stop before an ordinary CPU access, never retire an ungranted status or infer a released device ID."""
import argparse
import json
import return_run as m
from return_pair import HERE,CACHE,get,views,need,sha,digest


def run():
    imgs=views();size=get(HERE/"PAIR.json")["build"]["sections"][".return_text"]["bytes"];rows={}
    for h,stats in ((0,False),(0,True),(7,False),(7,True)):
        s=m.Fixture(16,11,3,stats,h,h,29,19,17,22)
        before=m.fixture(s,imgs["child"][1]);need(before==m.fixture(s,imgs["parent"][1]),"Different initial state")
        raw=s.tokens()[1][0]
        _,status,release=m.ports(h,s.put_slot,True);slot=m.TABLE_AT+2*s.producer
        names=[(slot,"table"),(m.COUNT,"count"),(m.PROD,"cursor")]+([(m.STATS+0x4c,"stat")] if stats else [])+[(release,"release")]
        for stage in m.PHASES:
            if not stats and stage=="stat":continue
            a,b=m.compare(imgs,s,raw,size,stage,before)
            writes=[name for addr,name in names if any(e[:2]==["w",addr] for e in b["events"])]
            expected=[] if stage=="status" else [n for _,n in names][:len(names) if stage=="caller" else [n for _,n in names].index(stage)]
            need(writes==expected,"Wrong prefix: "+stage)
            status_reads=sum(e[:2]==["r",status] for e in b["events"])
            need(status_reads==int(stage!="status") and all(x["ret"] is None for x in (a,b)),"A pending cut was credited as a return")
            if stage=="status":need(not any(z[0]=="acquire-return" for z in b["marks"]),"Early acquisition reported")
            rows[f"h{h}:{int(stats)}:{stage}"]=dict(stage=stage,writes=writes,status_reads=status_reads,
                parent_pc=a["halt"],child_pc=b["halt"],ordered=m.sha_events(b["events"]),events=len(b["events"]),
                returned=False,state={hex(addr):digest(buf) for addr,buf in b["after"].items()})
    return dict(pair=sha(HERE/"PAIR.json"),cases=rows,physical=False,guest_memory_injected_after_entry=False,
                scope="Instruction-entry observations of preexisting CPU ownership. No unavailable status was returned; a CPU release store is not engine quiescence.")


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");a=ap.parse_args()
    r=run();s=json.dumps(r,sort_keys=True,indent=2)+"\n";dest=HERE/"PREFIX.json"
    if a.write:dest.write_text(s)
    else:need(dest.read_text()==s,"Different pre-retirement prefixes")
    print(len(r["cases"]),"paired CPU prefixes matched")
