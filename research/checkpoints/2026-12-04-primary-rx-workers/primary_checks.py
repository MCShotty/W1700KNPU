"""Replay each independent primary RX qualification against the matched checkpoint it describes."""
import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from primary_build import HERE,STAGE,ENTRY,SITE,ROOT,image,parent,get,sha,digest,need,build
from primary_views import inputs as primary_inputs
from stage_views import inputs as stage_inputs

for p in sorted((HERE/'workers').iterdir()):sys.path.insert(0,str(p))


def leaf(a):
    from primary_rv32_images import load_primary
    from primary_rv32 import make_fixture,normal_cases,verify_case,verify_reoffer,sram_sha256
    native,actual=load_primary(a.primary,stage_cache=a.stage);b=get(HERE/'PRIMARY_PAIR.json')['build'];out={}
    def summary(f,r):
        return dict(lane=f.case.lane,outcome=r.outcome,calls=[asdict(v) for v in r.calls],edges=[asdict(v) for v in r.edges],
                    events=len(r.events),event_sha256=digest(json.dumps(r.events,separators=(',',':')).encode()),
                    initial=sram_sha256(f.ram),final=sram_sha256(r.ram))
    for c in normal_cases():
        f=make_fixture(c);out[c.name]={k:summary(f,r) for k,r in verify_case(f,native=native,candidate=actual).items()}
    reoffer={k:[summary(f,r) for f,r in rows] for k,rows in verify_reoffer(native=native,candidate=actual).items()}
    return dict(source_body=b['body_sha256'],cases=out,reoffer=reoffer,synthetic_leaf_services=True)


def real(a):
    import primary_rx_guest as v
    views=stage_inputs(a.stage);rows=v.qualify(views,primary=primary_inputs(a.primary))
    return dict(observations=rows,scope='real scheduler/free on selected, reader, stage and primary loader views')


def order(a):
    import audit_primary_order as v
    return v.audit(stage_inputs(a.stage))


def budget(a):
    import primary_rx_guest as v
    rows=v.qualify(stage_inputs(a.stage),primary=primary_inputs(a.primary),cases=('budget',))
    need(len(rows)==8,'Missing both lane budgets on each image')
    result=[]
    for row in rows:
        want=1 if row['lane'] else 256
        need(row['offered']==257 and row['drained']==row['free_count']==row['gdma_copies']==want,'Wrong native quota')
        keys=('lane','view','offered','drained','free_count','fifo_cursor','host_producer','gdma_copies')
        result.append({**{k:row[k] for k in keys},'observation_sha256':digest(json.dumps(row,sort_keys=True).encode())})
    return dict(trials=result)


def owner(a):
    import primary_owner_report as v
    return v.build_report(STAGE.with_name('2026-12-04-rx-staging-ingress')/'OWNER.json',STAGE/'OWNER_STAGE.json')


def caller(a):
    import primary_caller_probe as v
    return v.run(a.stage)


def linux(a):
    import primary_linux as v
    return v.verify(a.stage)


def linux_match(a):
    import primary_linux_match as v
    return v.verify(a.primary)


def raw(a):
    import verify_primary_delta as v
    with TemporaryDirectory(dir='/dev/shm') as td:
        d=Path(td);_,pr,ch,b=build(d)
        return v.verify(pr,ch,d/'primary.elf',get(parent.i['RAW']/'manifest.json'),expected_elf_sha256=b['elf'])


PARTS={'leaf':leaf,'raw':raw,'real':real,'budget':budget,'caller':caller,'order':order,'owner':owner,'linux':linux,'linux_match':linux_match}


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('part',nargs='+',choices=sorted(PARTS));ap.add_argument('--stage');ap.add_argument('--primary')
    ap.add_argument('--write',action='store_true');a=ap.parse_args();failed=[]
    for name in a.part:
        try:
            r=PARTS[name](a);out=dict(primary_pair=sha(HERE/'PRIMARY_PAIR.json'),stage_pair=sha(STAGE/'STAGE_PAIR.json'),
                                     evidence=r,physical=False,installable=False)
            s=json.dumps(out,sort_keys=True,indent=2)+'\n';p=HERE/('PRIMARY_'+name.upper()+'.json')
            if a.write:p.write_text(s)
            else:need(s.encode()==p.read_bytes(),'Qualification differs: '+name)
            print(name,'passed',flush=True)
        except Exception as exc:
            import traceback
            traceback.print_exc();failed.append(name)
    if failed:raise SystemExit('Failed: '+','.join(failed))
