"""Deliver compiled MT7996 initializer frames to the running RV32 with its real publication order."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
from types import SimpleNamespace

import caller_trace as caller
from pool_lifecycle import Memory, alias
from published_boot_state import boot_state
from refresh_inputs import HERE, LOCK, ROOT, digest, link, path_under, read_pinned, require, save
from verify_pool_trace import reserve
import test_rro_wire_native_pair as m


def durable_progress(out, log, row, memory_hash):
    log.flush()
    os.fsync(log.fileno())
    target=out/('progress-%03d.json'%row['sequence'])
    save(target,dict(sequence=row['sequence'],phase='activation',argument=row['argument'],
                     rolling_sha256=row['rolling_sha256'],complete_pool_sha256=memory_hash,
                     transcript_prefix_sha256=digest(out/'caller-rpc.jsonl'),terminal=False))
    with target.open('rb') as f: os.fsync(f.fileno())
    directory=os.open(out,os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(directory)
    finally: os.close(directory)


def drive(state, out, raw, extents, layout, phase):
    h,port,plan=state.h,state.port,state.plan
    memory=Memory(h,state.spans,[])
    counter=Counter()
    mapped,first,checks=0,None,{}
    rolling=hashlib.sha256()
    with (out/'caller-rpc.jsonl').open('x',buffering=1) as log:
        for seq,op,arg,wire,journal,prefill in caller.frames(raw):
            require(m.next_sequence(h)==seq,'Caller skipped or reused a firmware serial')
            if op==m.ENROLL:
                require(arg==mapped,'Unexpected allocation ordinal')
                span=extents[mapped]
                port.map_span(span)
                ptr=alias(span['dma'])
                initial=bytes(h.cpu.mem_read(ptr,span['reserved']))
                require(not any(initial),'New coherent allocation not zero')
                memory.regions[ptr]=bytearray(initial)
                mapped+=1
            scope=m.effect_scope(plan,journal,layout,op,arg)
            if op==m.PUBLISH:
                mem,off=memory.scope_offset(scope,extents[:mapped])
                require(off==0 and len(prefill)==scope['bytes'] and
                        mem[:len(prefill)]==h.cpu.mem_read(scope['base'],len(prefill)),
                        'CPU prefill targets changed or unallocated memory')
                # These are the bytes the unmodified host initializer wrote before calling the provider.
                h.cpu.mem_write(scope['base'],prefill)
                mem[:len(prefill)]=prefill
            writes=port.extent_writes
            flags,reply,rec=h.mailbox(wire,scope,address=port.request_address)
            obs=rec['counts']
            require(flags==7 and obs.get('mailbox_binding')==obs.get('mailbox_veneer')==1
                    and obs.get('blocks',0)>0, 'Firmware did not dispatch this request')
            m.reply(wire,reply)
            memory.reply(reply)
            host=SimpleNamespace(layout=layout,journal=journal)
            broker=m.compare_broker(h,host,plan,seq,out,'caller-'+str(seq))
            counts=tuple(obs.get(k,0) for k in ('table_writes','table_reads','extent_writes','extent_reads'))
            if op==m.PUBLISH:
                events=24576 if len(prefill)==65536 else 1024
                require(counts==(1,2,events,events) and port.extent_writes-writes==events and
                        h.get32(scope['table'])==scope['pointer'] and bytes(h.cpu.mem_read(scope['base'],len(prefill)))==prefill,
                        'Wrong native publication on CPU-initialized memory')
                struct.pack_into('<I',memory.sram,scope['table']-m.SRAM,scope['pointer'])
                if first is None: first=(seq,mapped)
            else:
                require(counts==(0,0,0,0) and port.extent_writes==writes, 'Metadata touched RRO DMA')
            checkpoint = phase=='activation' and (op==m.HARDWARE or op==m.PUBLISH and arg%8==7)
            if checkpoint or op==m.PUBLISH and arg in (0,128) or op==m.HARDWARE or (phase=='first-next' and first and op==m.ENROLL):
                checks[str(seq)]=memory.check()
            rolling.update(m.packed([seq,op,arg,mapped])+wire+reply+journal+prefill+bytes.fromhex(broker))
            entry=dict(sequence=seq,operation=op,argument=arg,allocated=mapped,request_sha256=m.digest(wire),
                       reply_sha256=m.digest(reply),journal_sha256=m.digest(journal),broker_sha256=broker,
                       host_prefill_sha256=m.digest(prefill),memory_counts=counts,rolling_sha256=rolling.hexdigest(),
                       wall_ns=rec['wall_ns'])
            log.write(json.dumps(entry)+'\n')
            if checkpoint:
                durable_progress(out,log,entry,checks[str(seq)])
            counter[op]+=1
            if phase=='first-next' and first and op==m.ENROLL:
                break
    require(first and counter[m.OPEN]==1 and first[1]==(3 if state.proof['profile']==0 else 1),
            'The first publication did not interleave with ENROLL')
    if phase=='activation':
        require(mapped==len(extents) and counter[m.PUBLISH]==129 and op==m.HARDWARE, 'Incomplete initialization')
        ready,obs=h.execute(m.READY_VENEER,[])
        require(ready==1 and obs['counts'].get('cold_ready_binding')==1,'RRO readiness gate did not open')
        before=m.metadata(h,layout)
        ready,_=h.execute(m.READY_VENEER,[],mstatus=8)
        require(ready==0 and m.metadata(h,layout)==before,'IRQ-enabled admission did not fail closed')
    else:
        require(first[1]+1==mapped and counter[m.PUBLISH]==1 and op==m.ENROLL,'Missing post-publication enrollment')
    return dict(phase=phase,operations=dict(counter),first_publish_sequence=first[0],enrolled_at_first=first[1],
                terminal_sequence=seq,terminal_journal_sha256=m.digest(journal),mapped_at_end=mapped,checks=checks,
                transcript_sha256=digest(out/'caller-rpc.jsonl'),rolling_sha256=rolling.hexdigest(),
                raw_firmware_executed=True,full_reset_matrix=False,physical_dma_retirement=False,hardware=False)


def run(args,out):
    cohort=path_under(caller.BASE,args.caller,directory=True)
    doc,_=read_pinned(cohort/'caller.json',args.caller_pin)
    require(doc['source_lock_sha256']==digest(LOCK) and doc['kernel_inputs_sha256']==caller.AUTH and
            doc['inputs']['fixture']==digest(caller.FIXTURE) and doc['inputs']['binary']==digest(path_under(cohort,'caller')),
            'Compiled initializer binding differs')
    record=doc['profiles'][args.profile]
    trace=path_under(cohort,f'caller-{args.profile}.bin')
    require(record['profile']==args.profile and trace.stat().st_size==record['trace_bytes']<=caller.LIMIT and
            digest(trace)==record['trace_sha256'],'Wrong actual caller trace')
    raw=trace.read_bytes()
    early,_=read_pinned(HERE/'SYNCED-START.json',caller.START_PIN)
    prefix,_=read_pinned(path_under(caller.BASE,f'synced-9fdf-enroll-{args.profile}-a/result.json'),
                         early['enrollment'][args.profile]['result_sha256'])
    state=boot_state(args,scoped=True)
    extents=prefix['rro_enrollment']['extents']
    begin=m.next_sequence(state.h)-1
    require(m.digest(state.plan)==record['plan_sha256'] and state.proof['source_lock_sha256']==doc['source_lock_sha256']
            and state.proof['published_plan']==prefix['published_plan'] and state.spans==prefix['modeled_allocations']
            and reserve(state.proof['modeled_pool_base'],state.dt['pool_size'],state.spans+extents)==prefix['rro_enrollment']['reserved_bytes'],
            'Cannot use caller records with this actual cold prefix')
    expected=caller.check(raw,state.plan,extents,begin)
    require(all(record[k]==v for k,v in expected.items()),'Caller trace readback differs')
    binary,_=m.build_oracle(out)
    classic=m.Oracle(binary,state.plan,out)
    okay=False
    try:
        w,j=classic.request(m.OPEN,begin+1)
        _,_,_,first,initial,_=next(caller.frames(raw))
        require(w==first and j==initial,'Caller and independent host OPEN differ')
        okay=True
    finally:
        classic.close(okay)
    result=drive(state,out,raw,extents,classic.layout,args.through)
    save(out/'result.json',dict(**state.proof,caller=record['trace_sha256'],caller_receipt_sha256=args.caller_pin,
         boot_helper_sha256=digest(HERE/'published_boot_state.py'),checker_sha256=digest(Path(__file__)),result=result))
    print('Raw MT7996 caller peer:',digest(out/'result.json'),result['terminal_sequence'],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('publication','publication-pin','adapter','adapter-pin','name','caller','caller-pin'):
        p.add_argument('--'+k,required=True)
    p.add_argument('--profile',type=int,choices=range(3),required=True)
    p.add_argument('--through',choices=('first-next','activation'),required=True)
    args=p.parse_args()
    out=link.output_name(caller.BASE,args.name)
    out.mkdir()
    try:
        run(args,out)
    except Exception as err:
        save(out/'failure.json',dict(profile=args.profile,through=args.through,error=repr(err),
             boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),passed=False))
        raise
    finally:
        subprocess.run(['sync','-f',out],check=True)
