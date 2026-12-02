"""Compare a freshly executed raw prefix to its compiled caller and previously verified peer."""
import argparse
from copy import deepcopy
import json

import published_runtime as active
from link_radio import digest, get, path_under, read_pinned, require
from verify_pool_trace import reply
from npu_replay_proof import QualificationError

HISTORICAL = 'ddce8cb78cd47f5253ecf37f2b8a2b0c456e9767f95dc3dbdf6c092db2509219'
RUNS = ('sync-9fdf-caller-first-0-b','sync-9fdf-caller-first-1-c','sync-9fdf-caller-first-2-c')


def rows(folder, pin, count):
    f=path_under(folder,'caller-rpc.jsonl')
    require(f.stat().st_size<=count*4096 and digest(f)==pin,'Wrong prefix transcript size/hash')
    data=[json.loads(x) for x in f.read_bytes().splitlines()]
    require(len(data)==count,'Wrong number of observed requests')
    return data


def compare(expected, actual, frames):
    for a,b,frame in zip(expected,actual,frames,strict=True):
        seq,op,arg,wire,journal,prefill=frame
        require('wall_ns' in b and type(b['wall_ns']) is int and 0<b['wall_ns']<=60_000_000_000,'RPC time out of bounds')
        require({k:v for k,v in a.items() if k!='wall_ns'}=={k:v for k,v in b.items() if k!='wall_ns'},
                'Raw guest behavior differs')
        require((b['sequence'],b['operation'],b['argument'])==(seq,op,arg) and
                [b[k] for k in ('request_sha256','reply_sha256','journal_sha256')]==
                [active.m.digest(x) for x in (wire,reply(wire),journal)] and
                b['host_prefill_sha256']==active.m.digest(prefill),'Current caller frame differs')


def verify(profile, name, pin):
    c=active.cap.old
    e,lockpin,_,rec,raw,_,_=active.cohort(profile)
    historical,_=read_pinned(c.HERE/'CALLER.json',HISTORICAL)
    oracle=historical['raw_caller_prefixes'][profile]
    checked=get(c.BASE,RUNS[profile])
    prev,_=read_pinned(checked/'result.json',oracle['result_sha256'])
    folder=get(active.link.link.SCRATCH,name)
    current,_=read_pinned(folder/'result.json',pin)
    require(current['source_lock_sha256']==lockpin and current['publication_sha256']==active.cap.PUBLISHED and
            current['helper_sha256']==digest(active.link.HERE/'published_runtime.py') and
            current['board_dtb_sha256']==e['board_dtb']['sha256'] and current['adapter_sha256']==active.OBSERVER and
            current['profile']==profile and current['caller_receipt_sha256']==active.CALLER and current['caller']==rec['trace_sha256'] and
            current['phase']=='first-next' and current['raw_reset'] and current['early_session_unchanged'] and
            current['early_version']==0x457 and current['harts_parked']==8 and
            current['synthetic_postload_plan_writes'] is False and current['hardware'] is False,'Wrong current raw execution')
    old,live=prev['result'],current['result']
    require({k:v for k,v in old.items() if k!='transcript_sha256'}==
            {k:v for k,v in live.items() if k!='transcript_sha256'} and live['raw_firmware_executed'] and
            len(live['checks'])==oracle['checked_pool_snapshots']==2,'Sparse-pool or terminal state differs')
    count=oracle['verified_rpc']
    a,b=rows(checked,old['transcript_sha256'],count),rows(folder,live['transcript_sha256'],count)
    it=iter(c.frames(raw));frames=[next(it) for _ in range(count)]
    compare(a,b,frames)
    for field in ('sequence','broker_sha256','host_prefill_sha256','memory_counts'):
        wrong=deepcopy(b);wrong[-1][field]='changed'
        try:compare(a,wrong,frames)
        except QualificationError:pass
        else: raise ValueError('Incorrect transcript accepted: '+field)
    return dict(profile=profile,result_sha256=pin,harts=current['harts_parked'],verified_rpc=count,
                terminal=live['terminal_sequence'],pool_checks=live['checks'],rolling_sha256=live['rolling_sha256'],
                killed_controls=4,physical_retirement=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('profile',type=int,choices=range(3));p.add_argument('name');p.add_argument('pin')
    a=p.parse_args();print(json.dumps(verify(a.profile,a.name,a.pin),indent=2))
