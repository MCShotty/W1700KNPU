"""Reproduce source, loader, original ingress, fragment publication and native nonlinear Linux receive."""
import argparse
from copy import deepcopy
import gc
import json
from pathlib import Path
import tempfile
from ingress_inputs import HERE,ROOT,parent,get,need,sha,digest
import ingress_contract as contract
import enqueue_compare
import pair
import rx_native
import sg_linux

def packed(v):return json.dumps(v,sort_keys=True,separators=(',',':')).encode()

def flow(code,data,linux,head,marker,split):
    g=rx_native.Guest(code,data);g.init();g.fixture(head,marker,'normal',split);g.indication('normal')
    first,last=g.consume();snapshot=lambda snap:dict(pages=[digest(p) for _,p in snap],descriptors=[digest(s) for s,_ in snap])
    host=[linux.run(head,first if mode=='first' else last,mode,marker,split)
          for mode in ('first','complete','queued-short','down','missing-posted')]
    records=[bytes(g.u.mem_read(rx_native.STAGE+12*k,12)).hex() for k in g.sidx]
    item=dict(head=head,marker=marker,split=list(split),source_returns=g.returned,host_indices=[v for _,rw,_,v in g.io if rw=='w'],
              staging_indices=[g.stage_head,rx_native.rd(g.u,rx_native.STAGE_OUT,2)],copies=[r[-1] for r in g.copies.completed],
              early_wait=g.held is not None,first_second_unowned=not first[1][0][0]&1,record_writers=[pc for pc,args in g.in_calls],
              enqueue_args=[args for _,args in g.in_calls],record_clear=records,indication_posts=g.chip,sem=g.sem,
              cache_service=g.cache_ops,snapshots=[snapshot(first),snapshot(last)],host=host,physical=False,forced_ready=False,
              native_initializer=dict(selectors=g.lookups,stores=g.init_stores,stopped_before_checked_stats=True))
    contract.flow(item);del g;gc.collect();return item

def stale(code,data,head,marker,mode):
    g=rx_native.Guest(code,data);g.init();g.fixture(head,marker,mode);g.indication(mode)
    result=dict(mode=mode,head=head,marker=marker,record_writes=len(g.writes),enqueues=len(g.in_calls),
                copies=g.copies.launches,source_returns=g.returned,ports=g.chip,staging_cursor=rx_native.rd(g.u,rx_native.STAGE_IN,2),
                indication_cursor=rx_native.rd(g.u,rx_native.IND_IDX),physical=False)
    del g;gc.collect();return result

def run(write=False):
    with tempfile.TemporaryDirectory(dir='/dev/shm') as td:
        tmp=Path(td);groups,proof=pair.published(tmp)
        compare=enqueue_compare.run(groups[0],groups[2]);linux=sg_linux.Build(tmp);flows=[];negatives=[]
        for head in (37,511):
            for marker in (0,1):
                for split in (rx_native.SPLIT,(1200,600)):
                    outcomes=[flow(*group,linux,head,marker,split) for group in groups]
                    need(outcomes[0]==outcomes[1]==outcomes[2],'Original/scheduler/ingress receive mismatch')
                    flows.append(outcomes[0])
                for mode in ('stale','address-stale'):
                    runs=[stale(*group,head,marker,mode) for group in groups]
                    need(runs[0]==runs[1]==runs[2],'Generation control differs');negatives.append(runs[0])
        doc=dict(variants=['selected-tx7','source-ring','source-ring-and-enqueue'],flows=flows,stale=negatives,
                 linux=linux.identity,source={p.name:sha(p) for p in HERE.glob('*.py') if p.name not in ('capture_owner.py','qualify.py')},
                 physical=False)
        all_data={'PAIR':proof,'ENQUEUE':compare,'RECEIVE':doc}
        for name,v in all_data.items():
            path=HERE/(name+'.json');text=json.dumps(v,sort_keys=True,indent=2)+'\n'
            if write:path.write_text(text)
            else:need(path.read_bytes()==text.encode(),'Receipt mismatch '+name)
        return dict(source_cases=compare['cases'],receive_cases=3*len(flows),native_linux_runs=3*len(flows)*5,
                    stale_cases=3*len(negatives),code=proof['build']['code'],receipts={n:sha(HERE/(n+'.json')) for n in all_data})

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');args=ap.parse_args()
    print(json.dumps(run(args.write),sort_keys=True))
