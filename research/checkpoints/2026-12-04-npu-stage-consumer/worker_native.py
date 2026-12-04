"""Replay independent verification workers on matched publications; keep private API receipts out of the tree."""
import argparse
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from stage_build import HERE,ROOT,READER,get,sha,need,build,parent
from stage_views import inputs
from stage_trace import frozen,digest
from many_linux import Host

for p in sorted((HERE/'workers').iterdir()):sys.path.insert(0,str(p))


def linux(views,tmp):
    import qualify_stage_linux as v
    res=v.run(views[0],views[2],Host(tmp));rows=res.pop('trials')
    need(len(rows)==60 and all(row['skb']['bytes']==1768 and row['skb']['frontier']=='ieee80211_rx_list' for row in rows),
         'Missing nonlinear packet trials')
    res['observations_sha256']=digest(frozen(rows));res['trials']=[]
    for row in rows:
        cuts=row['retained'];res['trials'].append({**{k:v for k,v in row.items() if k!='retained'},
                                                 'retained_count':len(cuts),'retained_sha256':digest(frozen(cuts))})
    return res


def pressure(views,tmp):
    import backpressure15,held_copy
    busy=backpressure15.run(views[0],views[2]);held=held_copy.run(views[0],views[2])
    need(len(busy)==6 and set(held)=={'selected','new'},'Incomplete pressure matrix')
    return dict(pressure=busy,copy=held,physical=False)


def raw(views,tmp):
    import verify_stage_delta,test_stage_delta
    _,pr,new,b=build(tmp)
    manifest=get(parent.i['RAW']/'manifest.json');elf=tmp/'stage.elf'
    return dict(audit=verify_stage_delta.verify(pr,new,elf,manifest,expected_elf_sha256=b['elf']),
                refusals=test_stage_delta.run(pr,new,elf,manifest))


def bridge(views,tmp):
    import bridge_probe
    return bridge_probe.run(500_000)


def main():
    a=argparse.ArgumentParser();a.add_argument('part',choices=('pressure','linux','raw','bridge'));a.add_argument('--views');a.add_argument('--write',action='store_true')
    args=a.parse_args();views=inputs(args.views)
    with TemporaryDirectory(dir='/dev/shm') as t:
        obs={'pressure':pressure,'linux':linux,'raw':raw,'bridge':bridge}[args.part](views,Path(t))
    out=dict(pair_sha256=sha(HERE/'STAGE_PAIR.json'),evidence=obs,physical=False,installed=False)
    p=HERE/('STAGE_'+args.part.upper()+'.json');s=json.dumps(out,sort_keys=True,indent=2)+'\n'
    if args.write:p.write_text(s)
    else:need(p.read_bytes()==s.encode(),'Staging worker replay differs: '+args.part)
    print(args.part,'passed',p.name)


if __name__=='__main__':main()
