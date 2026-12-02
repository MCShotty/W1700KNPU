"""Verify an already-emitted OPEN or a durable initialization checkpoint of the current serial raw run."""
import argparse
import hashlib
import io
import json

from full_replay import AREA, CALLER, LOCK, REF, SAFE, cap, digest, independent, known, need, predecessor_inputs


def read(name,p,input_pin,progress=None):
    need(SAFE.fullmatch(name) and p in (0,1,2),'Invalid replay')
    out=AREA/name;inp=json.loads(known(out/'inputs.json',input_pin).read_bytes())
    need(inp['format']=='w1700k-r38721-full-replay-inputs-v1' and inp['source_lock_sha256']==LOCK and
         inp['reference_sha256']==REF and inp['caller_sha256']==CALLER and inp['legacy_comparison'] is False and
         inp['hardware'] is False,'Not a genuine new raw run')
    root=AREA/'current-callers-a';rec=json.loads(known(root/'result.json',CALLER).read_bytes())['profiles'][p]
    raw=known(root/f'caller-{p}.bin',rec['trace_sha256']).read_bytes();m=cap.old.m
    seq,op,arg,wire,j,prefill=next(cap.old.frames(raw));plan=wire[32:248];folder=out/f'profile-{p}';log=folder/'caller-rpc.jsonl'
    need(op==m.OPEN and m.digest(plan)==rec['plan_sha256'] and log.resolve(strict=True)==log,'Wrong selected OPEN')
    if progress is None:
        ack=independent.reply(wire)
        layout=dict(session_magic=0x3153524e,plan_offset=16,owner_offset=232,session_bytes=30588)
        broker=independent.broker(layout,plan,j,seq);chain=hashlib.sha256(m.packed([seq,op,arg,0])+wire+ack+j+prefill+bytes.fromhex(broker)).hexdigest()
        with log.open('rb') as stream:first=stream.readline(4097)
        checksum=hashlib.sha256()
        independent.row(io.BytesIO(first),checksum,dict(sequence=seq,operation=op,argument=arg,allocated=0,request_sha256=m.digest(wire),
            reply_sha256=m.digest(ack),journal_sha256=m.digest(j),broker_sha256=broker,host_prefill_sha256=m.digest(prefill),
            memory_counts=[0,0,0,0],rolling_sha256=chain))
        count=1;pools=0;marker='first OPEN';pin=checksum.hexdigest()
    else:
        number,pin=progress;seq=int(number)
        marker=f'progress-{seq:03d}.json';given=json.loads(known(folder/marker,pin).read_bytes())
        need(given['sequence']==seq and given['phase']=='activation' and given['terminal'] is False,'Wrong checkpoint')
        _,geom,_=predecessor_inputs(p);checked,_,_,op,arg=independent.activation(folder,plan,raw,geom,seq,False)
        need(checked['checks'][str(seq)]==given['complete_pool_sha256'] and checked['rolling_sha256']==given['rolling_sha256']
             and checked['transcript_sha256']==given['transcript_prefix_sha256'] and arg==given['argument'],'Wrong durable frontier')
        count=sum(checked['operations'].values());pools=len(checked['checks'])
    return dict(source_lock_sha256=LOCK,inputs_sha256=input_pin,invocation=inp['invocation'],profile=p,
                marker=marker,marker_sha256=pin,sequence=seq,verified_rpcs=count,whole_pool_checks=pools,
                complete_profile=False,complete_matrix=False,world_modules_bound=False,physical_retirement=False)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('name');cli.add_argument('profile',type=int)
    cli.add_argument('input_pin');cli.add_argument('--progress',nargs=2,metavar=('SEQUENCE','SHA256'))
    a=cli.parse_args();print(json.dumps(read(a.name,a.profile,a.input_pin,a.progress),indent=2))
