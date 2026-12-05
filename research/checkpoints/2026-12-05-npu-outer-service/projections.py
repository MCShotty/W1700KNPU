"""Feed actual ordered CPU observations, separately from fixture inputs, to independent worker oracles."""
import argparse
import json

import outer_run as run
from outer_run import HERE, f, ins, n, p, need, sha
from workers_qa import invoke


def project(machine,case,events):
    s=case.fixture;initial=f.Fixture(run.setup(case));state=f.Fixture(machine.final)
    bs=[initial.read(a,2) for a in f.BAND_CUR];ready=[case.pattern[i%len(case.pattern)] if case.pattern else s.band for i in range(s.ready)]
    rxstart=[initial.read(f.RX_CUR+4*i) for i in (0,1)]
    # No valid previous RX publication is supplied by this fixture: its two port sentinels are not cursor values.
    plan11=dict(band_sizes=[512,1024],initial=dict(rx_next=rxstart,rx_last=[None,None],out_next=bs),
                calls=[dict(ring=s.ring,budget=case.budget,ready=[["ok",b] if i<s.free else ["no_id"] for i,b in enumerate(ready)])])
    latest=[None,None];twos=[];elevens=[];observations=[];slot=None;sent=None
    for e in events:
        if e[0]=="r" and isinstance(e[1],int) and f.slot(s.ring,0)<=e[1]<f.slot(s.ring,0)+32768 and (e[1]-f.slot(s.ring,0))%32==4:
            slot=(e[1]-f.slot(s.ring,0))//32
            if not e[3]>>31:observations.append("empty")
        elif e[:2]==("return","pop") and e[2]==ins.U32:
            twos.append(["no_id",slot]);observations.append("no-id")
        elif e[:2]==("call","publish"):
            row=["publish",e[2],e[3]];twos.append(row);elevens.append(row)
        elif e[0]=="w" and isinstance(e[1],int):
            for b in (0,1):
                if f.OUT[b]<=e[1]<f.OUT[b]+(f.BAND_MASK[b]+1)*16 and (e[1]-f.OUT[b])%16==4 and e[3]==0x40800000:
                    sent=(b,(e[1]-f.OUT[b])//16)
                if e[1]==f.RXREG+16*b:
                    row=["rx_index",b,e[3]];twos.append(row);elevens.append(row);latest[b]=e[3]
                if e[1]==f.PORT[b]+8:
                    twos.append(["band_index",b,e[3]]);elevens.append(["out_index",b,e[3]])
                if e[1]==f.RX_CUR+4*b:elevens.append(["rx_save",b,e[3]])
        elif e[:2]==("return","forward"):
            need(sent is not None and sent[0]==e[3] and e[2]==0,"No outgoing slot store for normal forward")
            twos.append(["forward",slot,*sent]);sent=None;observations.append("available")
    after=[state.read(a,2) for a in f.BAND_CUR];rn=[state.read(f.RX_CUR+4*i) for i in (0,1)]
    twos.append(["finish",rn[s.ring],*after,machine.result])
    return dict(fixture=dict(ring=s.ring,source_start=s.start,band_starts=bs,ready_bands=ready,budget=case.budget,free_ids=s.free),
                batch=twos,probes=observations,cursor_plan=plan11,
                cursor_observed=[dict(state=dict(rx_next=rn,rx_last=latest,out_next=after),events=elevens,returned=machine.result)],
                delay_stores=machine.delay_stores,returned=machine.result)


def capture():
    pack={};views=p.views();size=p.get(HERE/"PAIR.json")["build"]["sections"][".outer_text"]["bytes"]
    services=p.get(HERE/"SERVICE.json")["cases"]
    for name,c in run.scenes().items():
        def collect(a,b,c,left):
            old=project(a,c,left);new=project(b,c,[e for e,pc in b.events])
            need(old==new,"Mismatched worker projections");pack[name]=new
        row=run.case_run(views,c,name in f.SCENES,size,collect)
        need(json.loads(json.dumps(row))==services[name],"Fresh CPU evidence changed")
    pre="import json; rows=json.load(open('/out/observations.json'))\n"
    mixed=invoke(2,pre+"""import mixed_batch_oracle as m
for k,v in rows.items():
    f=v['fixture'];p=m.Fixture(f['ring'],f['source_start'],tuple(f['band_starts']),tuple(f['ready_bands']),f['budget'],f['free_ids'])
    m.validate_observed(p,v['batch'])
print(json.dumps(sorted(rows)))""",pack)
    budget=invoke(7,pre+"""import rv32_budget as m
out={}
for k,v in rows.items():
    f=v['fixture'];b=m.model_service(f['budget'],[m.Observation(x) for x in v['probes']])
    assert b.reason!=m.StopReason.TRACE_EXHAUSTED and b.return_flag==v['returned'] and b.probes==len(v['probes'])
    assert b.attempts==sum(e[0] in ('forward','no_id') for e in v['batch'])
    out[k]=[b.initial_remaining,b.remaining,b.attempts,b.successes,b.reason.value]
print(json.dumps(out))""",pack)
    cur=invoke(11,pre+"""import rx_cursor_checker as m
for k,v in rows.items():
    diff=m.check(v['cursor_plan'],v['cursor_observed']);assert not diff,(k,diff)
print(json.dumps(sorted(rows)))""",pack)
    delay=invoke(10,pre+"""import os,rx_empty_diag as m
from pathlib import Path
out={}
for tag in ('W24_PARENT_CODE','W24_CHILD_CODE'):
    b=Path(os.environ[tag]).read_bytes();read=lambda pc,n:b[pc-0x84000000:pc-0x84000000+n]
    instructions=m.decode_helper(read);g=m.decode_caller_guard(read)
    out[tag]={'instructions':len(instructions),'flag':g.flag_va}
d=m.countdown(150)
for k,row in rows.items():
    if row['delay_stores']:assert row['delay_stores']==[d.stores.value_at(i) for i in range(d.stores.count)]
out['observed_calls']=sorted(k for k,row in rows.items() if row['delay_stores'])
print(json.dumps(out))""",pack)
    return dict(service=sha(HERE/"SERVICE.json"),cases=len(pack),mixed_batch=mixed,cursor_state=cur,budget=budget,empty_delay=delay,
                physical=False,scope="Fresh CPU histories; model input and measured projections produced separately.")


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");args=ap.parse_args()
    r=capture();s=json.dumps(r,sort_keys=True,indent=2)+"\n";dest=HERE/"PROJECTIONS.json"
    if args.write:dest.write_text(s)
    else:need(s==dest.read_text(),"Independent projections changed")
    print(r["cases"],"actual CPU histories passed four independent worker projections")
