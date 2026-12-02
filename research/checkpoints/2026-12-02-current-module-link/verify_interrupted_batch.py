"""Audit the interrupted batch's recorded calls as a prefix, never as a finished native run."""
import argparse
import json
from tempfile import TemporaryDirectory
from pathlib import Path

from caller_trace import BASE, TEMPLATE
from refresh_inputs import digest, path_under, read_pinned, require
from verify_pool_trace import Reader, check_actions
import test_rro_wire_native_pair as m


def verify(run, trace_pin, count):
    source=path_under(BASE,run,directory=True)
    ref=path_under(BASE,'sync-9fdf-first-publish-a',directory=True)
    r,_=read_pinned(ref/'result.json',TEMPLATE)
    trace=path_under(source,'lifecycle.jsonl')
    require(not (source/'result.json').exists() and digest(trace)==trace_pin, 'Not the pinned interrupted trace')
    plan=path_under(source,'pool-plan.bin').read_bytes()
    en=r['rro_enrollment']
    es=en['extents']
    require(r['profile']==0 and m.digest(plan)==r['lifecycle']['plan_sha256'] and
            digest(path_under(source,'enrollment.jsonl'))==r['lifecycle']['enrollment_transcript_sha256'] and
            digest(path_under(ref,'pool-oracle'))==r['lifecycle']['host_oracle_sha256'],
            'Interrupted prefix differs before PUBLISH')
    with TemporaryDirectory(dir=BASE) as tmp:
        work=Path(tmp)
        binary,_=m.build_oracle(work)
        classic=m.Oracle(binary,plan,work)
        try:
            _,journal=classic.request(m.OPEN,r['rro_open']['sequence'])
            require(m.digest(journal)==r['rro_open']['journal_sha256'],'Different open state')
        finally:classic.close(True)
        reader=Reader(path_under(ref,'pool-oracle'),classic.layout,work)
        okay=False
        try:
            reader.process.stdin.write(plan+m.packed([r['rro_open']['sequence'],*(s['dma'] for s in es)]))
            reader.process.stdin.flush()
            for _ in es:reader.read(256+en['journal_bytes_per_frame'])
            alias=lambda n:(n&0x3fffffff)|0x40000000
            memory={alias(s['dma']):bytearray(s['reserved']) for s in r['modeled_allocations']}
            memory.update({alias(s['dma']):bytearray([0xa5])*s['reserved'] for s in es})
            with trace.open() as lines:
                pin,counts,n=check_actions(lines,reader,0,'pilot',en['rolling_sha256'],plan,en['last_sequence'],
                           memory,alias(r['modeled_pool_base']),es,r['lifecycle']['memory_checks'],prefix_count=count)
            okay=True
        finally:reader.close(okay)
    return dict(profile=0,phase='batch-publication',terminal=False,requested_publications=129,checked=dict(counts),
                final_verified_sequence=en['last_sequence']+count,rolling_sha256=pin,trace_sha256=trace_pin,
                matched_memory_checkpoints=n,hardware=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run',required=True)
    p.add_argument('--trace-pin',required=True)
    p.add_argument('--count',required=True,type=int)
    a=p.parse_args()
    print(json.dumps(verify(a.run,a.trace_pin,a.count),indent=2))
