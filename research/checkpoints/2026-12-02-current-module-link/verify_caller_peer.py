"""Read back terminal caller-order runs or a single durable prefix, without executing another guest."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

import caller_trace as c
from refresh_inputs import HERE, LOCK, digest, path_under, read_pinned, require
from verify_pool_trace import broker, pool_digest, reply, reserve
import test_rro_wire_native_pair as m


def verify(args):
    base=path_under(c.BASE,args.run,directory=True)
    authority=path_under(c.BASE,args.caller,directory=True)
    doc,_=read_pinned(authority/'caller.json',args.caller_pin)
    early,_=read_pinned(HERE/'SYNCED-START.json',c.START_PIN)
    if args.progress:
        require(not args.result_pin and re.fullmatch(r'progress-\d+\.json',args.progress),'Bad progress selection')
        mark,_=read_pinned(path_under(base,args.progress),args.progress_pin)
        require(mark['terminal'] is False and mark['phase']=='activation','Expected a prefix receipt only')
        phase,stop,terminal='activation',mark['sequence'],None
    else:
        terminal,_=read_pinned(path_under(base,'result.json'),args.result_pin)
        phase=terminal['result']['phase'];stop=terminal['result']['terminal_sequence']
        require(phase in ('activation','first-next') and terminal['caller_receipt_sha256']==args.caller_pin
                and terminal['profile']==args.profile,'Wrong completed caller run')
    i=args.profile
    pin=early['enrollment'][i]['result_sha256']
    prior,_=read_pinned(path_under(c.BASE,f'synced-9fdf-enroll-{i}-a/result.json'),pin)
    t,_=read_pinned(path_under(c.BASE,'sync-9fdf-first-publish-a/result.json'),c.TEMPLATE)
    plan_path=path_under(c.BASE,'sync-9fdf-first-publish-a/pool-plan.bin')
    require(digest(plan_path)==t['lifecycle']['plan_sha256'] and doc['source_lock_sha256']==digest(LOCK)
            ==prior['source_lock_sha256'] and doc['kernel_inputs_sha256']==c.AUTH,'Wrong source authority')
    plan=bytearray(plan_path.read_bytes())
    plan[36:40]=i.to_bytes(4,'little')
    rec=doc['profiles'][i]
    raw_path=path_under(authority,f'caller-{i}.bin')
    require(raw_path.stat().st_size==rec['trace_bytes']<=c.LIMIT and digest(raw_path)==rec['trace_sha256']
            and rec['plan_sha256']==m.digest(plan),'Wrong compiled trace')
    raw=raw_path.read_bytes()
    cold,extents=prior['modeled_allocations'],prior['rro_enrollment']['extents']
    require(reserve(prior['modeled_pool_base'],prior['pool_bytes'],cold+extents)==prior['rro_enrollment']['reserved_bytes'],
            'Wrong pool layout')
    start=prior['rro_open']['sequence']-1
    expected=c.check(raw,plan,extents,start)
    require(all(rec[k]==v for k,v in expected.items()),'Source trace does not reproduce')
    if terminal:
        require(terminal['source_lock_sha256']==doc['source_lock_sha256'] and terminal['raw_reset'] is True and
                terminal['synthetic_postload_plan_writes'] is False and terminal['harts_parked']==8 and
                terminal['publication_sha256']==prior['publication_sha256'] and terminal['published_plan']==prior['published_plan']
                and terminal['board_dtb_sha256']==prior['board_dtb_sha256'] and terminal['caller']==rec['trace_sha256']
                and terminal['modeled_allocations']==cold,'Raw prefix identity differs')
    count=stop-start
    require(0<count<=rec['frames'],'Out-of-range prefix')
    alias=lambda addr:(addr&0x3fffffff)|0x40000000
    memory={alias(s['dma']):bytearray(s['reserved']) for s in cold}
    mailbox=alias(cold[0]['dma'])
    checks={}
    counts=Counter()
    first=None
    allocated=0
    rolling,lines=hashlib.sha256(),hashlib.sha256()
    raw_frames=iter(c.frames(raw))
    with path_under(base,'caller-rpc.jsonl').open('rb') as log:
        for index in range(count):
            line=log.readline(4097)
            require(0<len(line)<=4096 and line.endswith(b'\n'),'Partial/missing RPC row')
            lines.update(line)
            x=json.loads(line)
            seq,op,arg,wire,journal,prefill=next(raw_frames)
            ack=reply(wire)
            memory[mailbox][:256]=ack
            if op==m.ENROLL:
                s=extents[allocated]
                lo=alias(s['dma'])
                require(arg==allocated and lo not in memory,'Reused extent')
                memory[lo]=bytearray(s['reserved'])
                allocated+=1
            b=broker(dict(session_magic=0x3153524e,plan_offset=16,owner_offset=232,session_bytes=30588),plan,journal,seq)
            demand=[0,0,0,0]
            if op==m.PUBLISH:
                first=first or (seq,allocated)
                role,sub=(5,0) if arg==128 else (1,arg)
                s,=(s for s in extents[:allocated] if (s['role'],s['index'])==(role,sub))
                require(len(prefill)==s['bytes'] and prefill==m.pattern(s['bytes'],0),'Wrong compiled prefill')
                memory[alias(s['dma'])][:len(prefill)]=prefill
                events=24576 if len(prefill)==65536 else 1024
                demand=[1,2,events,events]
            rolling.update(m.packed([seq,op,arg,allocated])+wire+ack+journal+prefill+bytes.fromhex(b))
            require((x['sequence'],x['operation'],x['argument'],x['allocated'])==(seq,op,arg,allocated) and
                    x['request_sha256']==m.digest(wire) and x['reply_sha256']==m.digest(ack) and
                    x['journal_sha256']==m.digest(journal) and x['broker_sha256']==b and x['memory_counts']==demand
                    and x['host_prefill_sha256']==m.digest(prefill) and x['wall_ns']>0 and
                    x['rolling_sha256']==rolling.hexdigest(),'Raw callback differs at '+str(seq))
            counts[str(op)]+=1
            if (op==m.PUBLISH and (arg in (0,128) or phase=='activation' and arg%8==7) or op==m.HARDWARE
                    or phase=='first-next' and first and op==m.ENROLL):
                checks[str(seq)]=pool_digest(memory)
        if terminal:require(log.read(1)==b'','Undeclared trailing RPCs')
    require(first==(rec['first_publish_sequence'],rec['allocated_at_first']),'Wrong first publication')
    if terminal:
        out=terminal['result']
        require(out['checks']==checks and out['transcript_sha256']==lines.hexdigest() and
                out['rolling_sha256']==rolling.hexdigest() and out['operations']==dict(counts) and
                out['mapped_at_end']==allocated and out['terminal_journal_sha256']==m.digest(journal)
                and out['enrolled_at_first']==first[1] and out['first_publish_sequence']==first[0]
                and out['raw_firmware_executed'] is True,'Wrong terminal evidence')
        require((phase=='activation' and op==m.HARDWARE and count==rec['frames']) or
                (phase=='first-next' and op==m.ENROLL and allocated==first[1]+1 and counts[str(m.PUBLISH)]==1),
                'Incomplete selected phase')
    else:
        require(mark['rolling_sha256']==rolling.hexdigest() and mark['complete_pool_sha256']==checks[str(stop)]
                and mark['argument']==arg and mark['transcript_prefix_sha256']==lines.hexdigest(),'Wrong durable prefix')
    return dict(profile=i,phase=phase,terminal=bool(terminal),verified_rpc=count,operations=dict(counts),
                first_publish_sequence=first[0],mapped_at_first=first[1],terminal_or_prefix_sequence=stop,
                rolling_sha256=rolling.hexdigest(),checked_pool_snapshots=len(checks),result_sha256=args.result_pin,
                complete_hardware=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('run','caller','caller-pin'):p.add_argument('--'+n,required=True)
    p.add_argument('--profile',type=int,choices=range(3),required=True)
    p.add_argument('--result-pin')
    p.add_argument('--progress')
    p.add_argument('--progress-pin')
    print(json.dumps(verify(p.parse_args()),indent=2))
