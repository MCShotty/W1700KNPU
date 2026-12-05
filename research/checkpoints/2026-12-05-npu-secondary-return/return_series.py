"""Fill the remaining space by returning unique CPU-held IDs through real public calls in one guest."""
import argparse
import json
import struct
import secondary_pair as p
from secondary_pair import HERE,get,sha,digest,need
import secondary_run as sim
import return_run as w


def prepare(s,image,tickets):
    n=sim.N;held=set(tickets);need(len(held)==len(tickets) and 0<len(held)<n and all(0<=v<n for v in held),"Not a unique local inventory")
    m=w.Memory(sim.seed(s,image));slot=s.params[0];con=(slot+len(held))%n
    ids=[(71+31*i)%n for i in range(n) if (71+31*i)%n not in held]
    need(len(ids)==n-len(held) and len(set(ids))==len(ids),"Bad resident set")
    table=s.fixture.small
    for i,id in enumerate(ids):m.put(table+2*((con+i)%n),2,id)
    for i in range(len(held)):m.put(table+2*((slot+i)%n),2,ids[-1])  # Stale bytes, outside the resident arc.
    m.put(sim.CONS,2,con);m.put(sim.PROD,2,slot);m.put(sim.COUNT,4,0xfffffff0);m.put(sim.ST,4,0xfffffffa)
    return m.frozen(),ids


def one(ims,h,sw,stats,n,reverse):
    s=sim.Scene(h,sw,stats,"last" if sw else "last-room");slot=s.params[0]
    tickets=[(0x3fff+257*i)%sim.N for i in range(n)]
    if reverse:tickets.reverse()
    before,initial=prepare(s,ims["parent"][1],tickets);need((before,initial)==prepare(s,ims["child"][1],tickets),"Different initial regions")
    exp=w.Oracle(before);boundaries=[];held=set(tickets);t=s.fixture.small
    for i,token in enumerate(tickets):
        need(token in held,"Returning an unowned token");held.remove(token);j=(slot+i)%sim.N
        sim.secondary(exp,s,expected_slot=j,held=token)
        boundaries.append((len(exp.events),[exp.mem.read(a,k) for a,k in ((sim.PROD,2),(sim.COUNT,4),(sim.ST,4),(t+2*j,2))]))
    need(not held,"Unreturned tokens")
    def boundary(vm,i):
        return [int.from_bytes(vm.mem_read(a,k),"little") for a,k in ((sim.PROD,2),(sim.COUNT,4),(sim.ST,4),(t+2*((slot+i)%sim.N),2))]
    sizes={"S":get(HERE/"PAIR.json")["build"]["sections"][".put_text"]["bytes"]}
    images={}
    for side in ("parent","child"):
        row=sim.run_guest(ims[side][0],before,s,"S"*n,side=="child",sizes,None,series=tickets,boundary=boundary)
        need(row["stages"]==boundaries and row["after"]==exp.mem.frozen() and row["events"]==exp.events,"Actual per-call or final state mismatch")
        need(len(row["source"])==(n if side=="child" else 0) and len(row["marks"])==5*n and
             [r[3] for r in row["marks"] if r[1]=="returned"]==[w.CALLER+16*(i+1) for i in range(n)],"Not all native public caller returns were observed")
        need(len([e for e in row["detail"] if e[1:4]==["w",sim.PROD,2] and e[0]==0x84004d6e])==n,"Cursor did not remain native")
        images[side]=dict(c_body_entries=len(row["source"]),program=row["program"],actual_returns=len(row["stages"]))
    con=exp.mem.read(sim.CONS,2);out=[exp.mem.read(t+2*((con+i)%sim.N),2) for i in range(sim.N)]
    need(con==exp.mem.read(sim.PROD,2) and out==initial+tickets and set(out)==set(range(sim.N)),"Incomplete or duplicated final inventory")
    seq=lambda xs:digest(b"".join(struct.pack("<H",x) for x in xs))
    return dict(hart=h,stats=stats,placed_high=sw,old_slot=slot,consumer=con,returned=n,resident_before=sim.N-n,
                resident_after=sim.N,readable_after=sim.N-1,held_back=out[-1],input_ids=seq(tickets),final_arc=seq(out),
                reversed=reverse,images=images,ordered=w.sha_events(exp.events),events=len(exp.events),
                first=boundaries[0][1],last=boundaries[-1][1],wraps=sum(x[1][0]==0 for x in boundaries),
                boundary_hash=digest(json.dumps(boundaries,separators=(",",":")).encode()))


def run():
    ims=p.views();rows={}
    for h,sw,stats,n in ((0,False,False,17),(0,True,True,64),(3,False,True,127),(7,True,False,96)):
        for rev in (False,True):rows[f"h{h}:{n}:{int(rev)}"]=one(ims,h,sw,stats,n,rev)
    return dict(pair=sha(HERE/"PAIR.json"),cases=rows,public_returns_per_image=sum(r["returned"] for r in rows.values()),
                physical=False,device_owned_ids=0,scope="One uninterrupted CPU-owned schedule per image and ordering; no allocation, external completion, or inter-call host writes.")


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");a=ap.parse_args();r=run()
    s=json.dumps(r,sort_keys=True,indent=2)+"\n";out=HERE/"SERIES.json"
    if a.write:out.write_text(s)
    else:need(s==out.read_text(),"Different continuous producers")
    print(r["public_returns_per_image"],"public returns per image across",len(r["cases"]),"continuous programs")
