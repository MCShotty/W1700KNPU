"""Independently reconstruct a durable raw-profile prefix or terminal receipt without running the guest."""
import argparse
from collections import Counter
import hashlib
import json
import re
from tempfile import TemporaryDirectory
from pathlib import Path

import full_profile as full
from link_radio import digest, get, path_under, read_pinned, require
from verify_pool_trace import broker, pool_digest, reply, reserve

r,cur,m=full.r,full.current,full.current.m
ALIAS=lambda address:(address & 0x3fffffff)|0x40000000
STARTUP='9838b7b85d598fbb0292789f002f5764fc9b5930d494fc618d599da82e8515a3'


def unique(pairs):
    out={}
    for key,value in pairs:
        require(key not in out,'Duplicate JSON field: '+key)
        out[key]=value
    return out


def equal(a,b):
    return json.dumps(a,sort_keys=True,allow_nan=False)==json.dumps(b,sort_keys=True,allow_nan=False)


def row(log,checksum,expected):
    buf=log.readline(4097)
    require(0<len(buf)<=4096 and buf.endswith(b'\n'),'Missing, oversized or partial RPC row')
    actual=json.loads(buf,object_pairs_hook=unique)
    wall=actual.pop('wall_ns',None)
    require(type(wall) is int and wall>0 and equal(actual,expected),'RPC differs from current C oracle at '+str(expected['sequence']))
    checksum.update(buf)


def activation(folder,plan,raw,prefix,stop,complete):
    cold,ext=prefix['modeled_allocations'],prefix['rro_enrollment']['extents']
    require(reserve(prefix['modeled_pool_base'],prefix['pool_bytes'],cold+ext)==prefix['rro_enrollment']['reserved_bytes'],
            'Invalid expected full placement')
    mem={ALIAS(s['dma']):bytearray(s['reserved']) for s in cold}
    mb=ALIAS(cold[0]['dma']);allocated=0;first=None;checks={};counts=Counter()
    chain=hashlib.sha256();lines=hashlib.sha256()
    layout=dict(session_magic=0x3153524e,plan_offset=16,owner_offset=232,session_bytes=30588)
    with path_under(folder,'caller-rpc.jsonl').open('rb') as log:
        for seq,op,arg,wire,j,prefill in cur.cap.old.frames(raw):
            ack=reply(wire);mem[mb][:256]=ack;counts[str(op)]+=1
            seen=[0,0,0,0]
            if op==m.ENROLL:
                s=ext[allocated];ptr=ALIAS(s['dma'])
                require(arg==allocated and ptr not in mem,'Reused extent')
                mem[ptr]=bytearray(s['reserved']);allocated+=1
            if op==m.PUBLISH:
                first=first or (seq,allocated)
                role,idx=(5,0) if arg==128 else (1,arg)
                s,=(x for x in ext[:allocated] if (x['role'],x['index'])==(role,idx))
                require(len(prefill)==s['bytes'] and prefill==m.pattern(len(prefill),0),'Unexpected host prefill')
                mem[ALIAS(s['dma'])][:len(prefill)]=prefill
                n=24576 if len(prefill)==65536 else 1024
                seen=[1,2,n,n]
            b=broker(layout,plan,j,seq)
            chain.update(m.packed([seq,op,arg,allocated])+wire+ack+j+prefill+bytes.fromhex(b))
            row(log,lines,dict(sequence=seq,operation=op,argument=arg,allocated=allocated,request_sha256=m.digest(wire),
                reply_sha256=m.digest(ack),journal_sha256=m.digest(j),broker_sha256=b,host_prefill_sha256=m.digest(prefill),
                memory_counts=seen,rolling_sha256=chain.hexdigest()))
            if (op==m.PUBLISH and (arg in (0,128) or arg%8==7)) or op==m.HARDWARE:
                checks[str(seq)]=pool_digest(mem)
            if seq==stop:break
        require(seq==stop and first is not None,'Requested activation position was never reached')
        if complete:require(op==m.HARDWARE and not log.read(1),'Incomplete or extended activation')
    a=dict(phase='activation',operations=dict(counts),first_publish_sequence=first[0],enrolled_at_first=first[1],
           terminal_sequence=seq,terminal_journal_sha256=m.digest(j),mapped_at_end=allocated,checks=checks,
           transcript_sha256=lines.hexdigest(),rolling_sha256=chain.hexdigest(),raw_firmware_executed=True,
           full_reset_matrix=False,physical_dma_retirement=False,hardware=False)
    return a,mem,mb,op,arg


def tail(folder,target,plan,raw,prefix,mem,mailbox,stop,terminal):
    chain=hashlib.sha256(bytes.fromhex(target['activation_journal_sha256']));lines=hashlib.sha256()
    checks={};counts=Counter();ext=prefix['rro_enrollment']['extents']
    with TemporaryDirectory(dir=get(r.link.SCRATCH,r.STAGE)) as temp:
        tmp=Path(temp);classic,exe=full.ref.build(tmp)
        href,_=read_pinned(get(r.link.SCRATCH,'ff3d-host-tail-a')/'reference.json',full.REFERENCE)
        require(digest(exe)==href['host_oracle_sha256'],'Wrong independent oracle')
        h,seq=full.ref.advance_to_activation(tmp,classic,exe,raw,plan,prefix)
        okay=False
        try:
            require(seq==target['activation_sequence'] and m.digest(h.journal)==target['activation_journal_sha256'],
                    'Independent activation does not match')
            with path_under(folder,'tail-rpc.jsonl').open('rb') as log:
                for op,sid,gen in full.ref.tail_steps():
                    seq+=1
                    wire,ack,j,b=full.ref.record(h,op,sid,gen,plan,seq,chain)
                    mem[mailbox][:256]=ack;writes=0
                    if op==m.RESET:
                        scope=m.effect_scope(plan,j,h.layout,op,sid);span=ext[scope['slot']]
                        ptr=ALIAS(span['dma']);off=scope['base']-ptr;size=scope['bytes']
                        require(scope['pointer']==ptr and ptr in mem and 0<=off<=span['bytes']-size and size==8192,
                                'Reset target outside the enrolled allocation')
                        mem[ptr][off:off+size]=m.pattern(size,0x35);writes=1024
                    counts[str(op)]+=1
                    row(log,lines,dict(sequence=seq,operation=op,argument=sid,generation=gen,
                        request_sha256=m.digest(wire),reply_sha256=m.digest(ack),journal_sha256=m.digest(j),
                        broker_sha256=b,rolling_sha256=chain.hexdigest(),extent_writes=writes))
                    if (op==m.MCU_COMPLETE and (sid%128==127 or sid==1024)) or op==m.CLOSE:
                        checks[str(seq)]=pool_digest(mem)
                        expected=dict(sequence=seq,generation=gen,session=sid,pool_sha256=checks[str(seq)],
                                      rolling_sha256=chain.hexdigest(),terminal=False)
                        checkpoint=json.loads(path_under(folder,f'tail-check-{seq}.json').read_bytes())
                        require(equal(checkpoint,expected),'Wrong retained-memory frontier')
                    if str(seq) in target['boundaries']:
                        require(target['boundaries'][str(seq)]==dict(rolling_sha256=chain.hexdigest(),journal_sha256=m.digest(j)),
                                'Wrong generation boundary')
                    if seq==stop:break
                require(seq==stop and str(seq) in checks,'Not a complete tail frontier')
                if terminal:
                    require(op==m.CLOSE and not log.read(1) and seq==target['terminal_sequence'] and
                            dict(counts)==target['tail_counts'] and chain.hexdigest()==target['rolling_sha256'],'Missing held CLOSE')
                    full.ref.closing(h,len(ext))
            okay=True
        finally:h.close(okay)
    return dict(counts=dict(counts),terminal_sequence=seq,rolling_sha256=chain.hexdigest(),complete_pool_checks=checks,
                transcript_sha256=lines.hexdigest(),all_extents_retained=True)


def verify(args):
    folder=get(r.link.SCRATCH,args.run)
    inputs,_=read_pinned(folder/'inputs.json',args.inputs_pin)
    prod,reference=full.bindings(inputs['producer'],inputs['producer_sha256'])
    pr=inputs['profile']
    require(type(pr) is int and pr in (0,1,2) and inputs['source_lock_sha256']==prod['source_lock_sha256'] and
            inputs['reference_sha256']==full.REFERENCE and inputs['caller_sha256']==cur.CALLER and
            inputs['helpers']==full.helper_pins(),'Unbound raw run')
    _,_,_,rec,raw,plan,prefix=cur.cohort(pr);target=reference['profiles'][pr]
    key=args.marker
    require(key in ('result.json','activation.json') or re.fullmatch(r'(progress-|tail-check-)[0-9]+\.json',key),
            'Unknown proof type')
    doc,_=read_pinned(path_under(folder,key),args.pin)
    finished=key=='result.json'
    early=key.startswith('progress-')
    at=doc['sequence'] if early else target['activation_sequence']
    a,mem,mb,op,arg=activation(folder,plan,raw,prefix,at,not early)
    if early:
        require(key==f'progress-{at:03d}.json' and equal(doc,dict(sequence=at,phase='activation',argument=arg,
                rolling_sha256=a['rolling_sha256'],complete_pool_sha256=a['checks'][str(at)],
                transcript_prefix_sha256=a['transcript_sha256'],terminal=False)),'Wrong durable activation prefix')
    else:
        require(equal(a,json.loads(path_under(folder,'activation.json').read_bytes(),object_pairs_hook=unique)) and
                a['terminal_journal_sha256']==rec['terminal_journal_sha256'],'Raw activation did not independently reproduce')
    n=sum(a['operations'].values());checked=len(a['checks']);end=at
    if finished or key.startswith('tail-check-'):
        end=target['terminal_sequence'] if finished else doc['sequence']
        require(finished or (key==f'tail-check-{end}.json' and doc['terminal'] is False),'Wrong tail checkpoint selection')
        t=tail(folder,target,plan,raw,prefix,mem,mb,end,finished)
        n+=sum(t['counts'].values());checked+=len(t['complete_pool_checks'])
        if finished:
            startup,_=read_pinned(r.HERE/'RUNTIME.json',STARTUP)
            boot,_=read_pinned(get(r.link.SCRATCH,f'ff3d-caller-prefix-{pr}-b')/'result.json',
                               startup['verified_raw_prefixes'][pr]['result_sha256'])
            boot={k:v for k,v in boot.items() if k not in ('phase','result','helper_sha256')}
            require(all(k in doc and equal(doc[k],v) for k,v in boot.items()) and
                    doc['independent_terminal_readback'] is False,'Terminal raw boot identity differs from its checked startup')
            require(doc['format']=='w1700k-rebased-raw-positive-profile-v1' and doc['source_lock_sha256']==inputs['source_lock_sha256']
                    and doc['profile']==pr and doc['producer_sha256']==inputs['producer_sha256'] and
                    doc['helpers']==inputs['helpers'] and doc['caller_receipt_sha256']==cur.CALLER and
                    doc['publication_sha256']==cur.cap.PUBLISHED and doc['reference_sha256']==full.REFERENCE and
                    doc['raw_reset'] is True and doc['harts_parked']==8 and doc['early_session_unchanged'] is True and
                    doc['synthetic_postload_plan_writes'] is False and equal(doc['initialization'],a) and equal(doc['tail'],t) and
                    doc['positive_requests']==n==target['required_total'] and doc['full_positive_profile'] is True and
                    doc['modeled_mcu_completions']==2050 and doc['hardware'] is False and doc['physical_retirement'] is False,
                    'Terminal profile provenance, coverage or readback differs')
    return dict(profile=pr,input_sha256=args.inputs_pin,marker=key,marker_sha256=args.pin,verified_rpcs=n,
                sequence=end,complete_pool_comparisons=checked,complete_positive_profile=finished,
                independent_reconstruction=True,firmware_reexecuted_by_verifier=False,hardware=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('run','inputs-pin','marker','pin'):p.add_argument('--'+k,required=True)
    print(json.dumps(verify(p.parse_args()),indent=2))
