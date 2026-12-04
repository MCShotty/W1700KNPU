"""Translate actual shared-RAM CPU accesses into the independent worker's typed ownership certificates."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from buffer_pair import HERE, ORIGINAL, TARGET, digest, get, need, sha, views
from shared_pop import CASES, GP, CUR, TAB, PORT, run_case
from buffer_workers import box


def certificate(machine, harts, slot, scene):
    cur,limit,bound,_,stats=CASES[scene]
    table=[int.from_bytes(machine.cpu.mem_read(TAB+2*i,2),"little") for i in range(limit)]
    port=dict(selector=slot|0x80,limit=limit,cursor=cur,boundary=bound,table=table,pop=0xffffffff,
              stats=dict(pop=0xffffffff,empty=0xffffffff) if stats else None)
    counters={GP+0x7f0:"pop"}
    if stats:counters.update({machine.stats+0x50:"stats_pop",machine.stats+0x54:"stats_empty"})
    configured=[dict(hart=h,port=slot) for h in harts]
    last, tickets, granted, events = {}, {}, set(), []
    def emit(h,kind,**values):events.append(dict(hart=h,kind=kind,**values))
    for h,op,*r in machine.events:
        if op=="mhartid":continue
        if op=="model-grant":
            granted.add(h)
            continue
        if op=="return":
            ticket=tickets.get(h)
            emit(h,"return",empty=ticket is None,ticket=ticket,a0=r[0])
            continue
        addr,width,val=r
        if addr==PORT+0x180+slot*4:
            need(op=="write" and width==4,"Bad actual request")
            emit(h,"issue",request_addr=addr,request_value=val,read_addr=PORT+slot*4)
        elif addr==PORT+slot*4:
            need(op=="read" and width==4 and h in granted,"No corresponding modeled arbitration decision")
            granted.remove(h);emit(h,"grant",read_addr=addr,readback=val)
        elif addr==PORT+0x200+slot*4:
            need(op=="write" and width==4,"Bad actual release")
            emit(h,"release",release_addr=addr,release_value=val)
        elif addr in counters or addr==CUR:
            if op=="read":last[h,addr]=val
            elif addr==CUR:
                emit(h,"cursor",before=last.pop((h,addr)),after=val)
            else:emit(h,"counter",name=counters[addr],before=last.pop((h,addr)),after=val)
        elif TAB<=addr<TAB+limit*2:
            need(op=="read" and width==2 and h not in tickets,"Ambiguous ticket")
            tickets[h]=val;emit(h,"ticket",index=(addr-TAB)//2,ticket=val)
    need(not granted,"Unmatched grant/read at this sampled boundary")
    return dict(ports=[port],harts=configured,events=events)


def run():
    images=views();saved=get(HERE/"SHARED_POP.json")["cases"]
    docs={};states={}
    for harts,slot in (((0,7),19),((3,7),31)):
        for order in (harts,harts[::-1]):
            for scene in CASES:
                for cut in ("both-pending","first-read","before-first-release","first-returned","second-returns-first","complete"):
                    key=f"{harts[0]}-{harts[1]}:grant-{order[0]}-{order[1]}:{scene}:{cut}"
                    captures=[]
                    for label,pc in (("parent",ORIGINAL),("child",TARGET)):
                        out=run_case(images[label][0],pc,harts,order,slot,scene,cut,
                                     lambda m:captures.append(certificate(m,harts,slot,scene)))
                        need(out["ordered"]==saved[key]["ordered"],"Different underlying CPU trace")
                    need(captures[0]==captures[1],"Different typed events from parent/child")
                    docs[key]=captures[0]
    role,=(HERE/"workers").glob("01-*")
    with TemporaryDirectory(dir="/dev/shm") as tmp:
        td=Path(tmp);(td/"cases.json").write_text(json.dumps(docs))
        code="""import json
from rx_id_pop_history import check_certificate
cases=json.load(open('/out/cases.json'))
print(json.dumps({k:check_certificate(d, require_complete=k.endswith((':complete',':second-returns-first'))) for k,d in cases.items()}))
"""
        summaries=json.loads(box(HERE,role,td,["python3","-B","-c",code]))
    for k,summary in summaries.items():
        actual=saved[k];port,=summary["ports"]
        need(port["cursor"]==actual["cursor"] and port["holder"]==actual["active"] and
             port["pop"]==(0xffffffff+actual["successes"])&0xffffffff,"Independent state differs")
        need(bool(summary["complete"])==(len(actual["return_order"])==2) and
             [x["hart"] for x in summary["returns"]]==actual["return_order"],"Independent return order differs")
        states[k]=dict(typed_events=len(docs[k]["events"]),complete=summary["complete"],
                       certificate=digest(json.dumps(docs[k],sort_keys=True,separators=(",",":")).encode()),
                       summary=digest(json.dumps(summary,sort_keys=True,separators=(",",":")).encode()))
    return dict(shared=sha(HERE/"SHARED_POP.json"),verifier=sha(role/"rx_id_pop_history.py"),cases=states,
                scope="Typed read completions are tied to modeled exclusive grants, not physical acknowledgements.",physical=False)


if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--write",action="store_true");a=p.parse_args()
    x=run();s=json.dumps(x,sort_keys=True,indent=2)+"\n";f=HERE/"CERTIFICATES.json"
    if a.write:f.write_text(s)
    else:need(f.read_bytes()==s.encode(),"Different worker certificate results")
    print(len(x["cases"]),"typed certificates checked on fresh native and reconstructed traces")
