"""Serial CPU pool transactions; track the extra resident slot independently of guest counters."""
import argparse
from collections import deque
import json
import random
import return_run as m
from return_pair import HERE,need,sha,digest,get,views


def cases():
    for h,k in ((0,0),(2,2),(2,7),(7,0)):
        tag=f"h{h}-h{k}"
        yield tag+":empty-wrap",m.Fixture(8,6,0,True,h,k,3,19),["pop","put","pop","pop","put","pop","put","pop"],None
        yield tag+":full-return",m.Fixture(8,3,6,False,h,k,3,19),["put","pop","put","pop","pop","pop","put","pop"],None
        yield tag+":minimum",m.Fixture(2,1,0,True,h,k,3,19),["put","pop","pop","put","pop","put","pop"],None
        yield tag+":long",m.Fixture(16,13,4,True,h,k,3,19),None,1907+31*h+k


def run():
    imgs=views();size=get(HERE/"PAIR.json")["build"]["sections"][".return_text"]["bytes"];rows={}
    for name,s,sequence,seed in cases():
        before=m.fixture(s,imgs["child"][1]);need(before==m.fixture(s,imgs["parent"][1]),"Different initial pool state")
        resident,available_ids=s.tokens();queue=deque(resident);owned=set(available_ids);initial=list(queue)
        rng=random.Random(seed) if sequence is None else None;steps=[];pushes=[];pops=[]
        for i in range(96 if rng is not None else len(sequence)):
            if rng is None:op=sequence[i]
            elif len(queue)==s.limit:op="pop"
            elif len(queue)==1:op="put" if rng.randrange(4) else "pop"
            else:op=("pop","put")[rng.randrange(2)]
            prior=m.Memory(before);cons=prior.read(m.CONS,2);prod=prior.read(m.PROD,2)
            need(len(queue)==1+(prod-cons-1)%s.limit,"Miscounted reserved resident slot")
            if op=="put":
                need(owned and len(queue)<s.limit,"Attempt to return an unowned ID or overwrite a live slot")
                ticket=sorted(owned)[rng.randrange(len(owned)) if rng else 0]
                owned.remove(ticket);queue.append(ticket);pushes.append(ticket);wanted=0
            else:
                ticket=0;wanted=queue.popleft() if len(queue)>1 else m.U32
                if wanted!=m.U32:need(wanted not in owned,"Duplicate CPU allocation");owned.add(wanted)
                pops.append(wanted)
            left,right=m.compare(imgs,s,ticket,size,before=before,op=op)
            need(left["ret"]==right["ret"]==wanted and left["after"]==right["after"],"Different item or guest data")
            before=right["after"];after=m.Memory(before);c=after.read(m.CONS,2);p=after.read(m.PROD,2)
            stored=[after.read(m.TABLE_AT+2*((c+n)%s.limit),2) for n in range(len(queue))]
            need(stored==list(queue) and (c+len(queue))%s.limit==p and set(queue).isdisjoint(owned) and
                 set(queue)|owned==set(range(s.limit)) and len(queue)==len(set(queue)),"Lost or duplicated CPU fixture ownership")
            steps.append([op,ticket if op=="put" else wanted,cons,prod,c,p,len(queue)-1,m.sha_events(right["events"])])
        rows[name]=dict(put_hart=s.put_hart,pop_hart=s.pop_hart,limit=s.limit,initial_resident=initial,steps=steps,puts=pushes,pops=pops,
                        final_resident=list(queue),final_cpu_owned=sorted(owned),state={hex(a):digest(b) for a,b in before.items()})
    return dict(pair=sha(HERE/"PAIR.json"),cases=rows,simultaneous_harts=False,engine_owned_ids=0,physical=False,
                scope="Ordinary serialized CPU-only put/pop operations, nonoverlapping CPU ownership. Last resident slot is not yet readable; not a TXFREE or device generation.")


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");a=ap.parse_args()
    r=run();s=json.dumps(r,sort_keys=True,indent=2)+"\n";out=HERE/"CHAIN.json"
    if a.write:out.write_text(s)
    else:need(s==out.read_text(),"Changed ID-return chain behavior")
    print(len(r["cases"]),"serialized chains;",sum(len(v["steps"]) for v in r["cases"].values()),"complete CPU transactions per image")
