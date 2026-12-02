"""Run one producer-bound positive profile: real MT7996 startup order, two reset generations, held CLOSE."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

import caller_peer as peer
import caller_tail_reference as ref
import caller_trace as c
from pool_lifecycle import Memory, alias
from published_boot_state import boot_state
from refresh_inputs import HERE, LOCK, ROOT, current_evidence, digest, link, path_under, read_pinned, require, save, storage
from verify_pool_trace import reply
import test_rro_wire_native_pair as m

REFERENCE='85ba7e6983d8eb1709986091718a97209ee9fb77f40904763def0de774a370ca'


def inputs(args):
    e=current_evidence()
    pdir=path_under(c.BASE,args.producer,directory=True)
    producer,_=read_pinned(path_under(pdir,'producer.json'),args.producer_pin)
    t,_=read_pinned(path_under(c.BASE,'sync-9fdf-tail-reference-a/reference.json'),REFERENCE)
    require(producer['format']=='w1700k-december-module-producer-v1' and producer['source_lock_sha256']==digest(LOCK)
            ==t['source_lock_sha256'] and producer['kernel_inputs_sha256']==t['kernel_inputs_sha256']==c.AUTH
            and producer['checked_pair']==e['firmware_install']['installed'] and t['caller_sha256']==ref.CPIN and
            t['positive_total']==19261 and t['raw_firmware_executed'] is False and
            producer['package_readback']['autoload_verified'] is True and producer['wifi_scripts']['recorded_owners_verified'] is True,
            'Wrong source, module, Wi-Fi or reference authority')
    require(producer['modules_loaded'] is False and producer['hardware'] is False and
            producer['package_readback']['extracted_modules']>=len(producer['closure']['modules']),
            'Insufficient packaged module readback')
    k=path_under(link.SCRATCH,producer['paths']['kernel'],directory=True)
    kr,_=read_pinned(k/'kernel-result.json',producer['kernel_receipt_sha256'])
    require(kr['inputs_sha256']==c.AUTH and all(digest(path_under(k/'kbuild',n))==v for n,v in kr['outputs'].items()),
            'Producer kernel artifacts changed')
    w=path_under(link.SCRATCH,producer['paths']['wireless'],directory=True)
    radio,_=read_pinned(w/'wireless-result.json',producer['wireless_receipt_sha256'])
    require(radio['dependency_closure']==producer['closure'],'Radio module graph differs')
    return producer,t


def activation_memory(state,raw,extents,at):
    h=state.h
    memory=Memory(h,state.spans,[])
    for s in state.spans:
        memory.regions[alias(s['dma'])]=bytearray(s['reserved'])
    for s in extents:
        memory.regions[alias(s['dma'])]=bytearray(s['reserved'])
    for seq,op,arg,wire,j,prefill in c.frames(raw):
        memory.reply(reply(wire))
        if op==m.PUBLISH:
            role,idx=(5,0) if arg==128 else (1,arg)
            s,=(s for s in extents if (s['role'],s['index'])==(role,idx))
            ptr=alias(s['dma'])
            memory.regions[ptr][:len(prefill)]=prefill
            table=m.SESSION_TABLE if arg==128 else m.BLOCK_TABLE+arg*4
            require(h.get32(table)==ptr,'Missing actual activation table entry')
    require(op==m.HARDWARE and memory.check()==at['checks'][str(seq)],
            'Live activation pools and compiled CPU preimages differ')
    return memory


def tail(state,activation,raw,extents,h,seq,target,out):
    engine=state.h
    memory=activation_memory(state,raw,extents,activation)
    initial=m.digest(h.journal)
    require(initial==target['activation_journal_sha256']==activation['terminal_journal_sha256'] and
            seq==activation['terminal_sequence']==target['activation_sequence'],'Cannot continue the actual live caller')
    m.compare_broker(engine,h,state.plan,seq,out,'actual-activation')
    expected=hashlib.sha256(bytes.fromhex(initial))
    observed=expected.copy()
    counts=Counter();checks={}
    with (out/'tail-rpc.jsonl').open('x',buffering=1) as log:
        for op,arg,gen in ref.tail_steps():
            seq+=1
            require(m.next_sequence(engine)==seq,'Actual control serial changed')
            wire,ack,j,b=ref.record(h,op,arg,gen,state.plan,seq,expected)
            scope=m.effect_scope(state.plan,j,h.layout,op,arg)
            if op==m.RESET:
                mem,off=memory.scope_offset(scope,extents)
                data=b'\x35'*scope['bytes']
                # Explicit intervening device data model, not a simulated firmware reset.
                engine.cpu.mem_write(scope['base'],data)
                mem[off:off+len(data)]=data
            before=state.port.extent_writes
            flags,response,rc=engine.mailbox(wire,scope,address=state.port.request_address)
            hooks=rc['counts']
            require(flags==7 and response==ack and hooks.get('mailbox_binding')==hooks.get('mailbox_veneer')==1 and
                    hooks.get('blocks',0)>0,'Actual reset/control reply differs')
            memory.reply(response)
            actual=m.compare_broker(engine,h,state.plan,seq,out,'actual-tail-'+str(seq))
            require(actual==b,'Actual broker and host state differ')
            if op==m.RESET:
                memory.expect_effect(scope,hooks,mem,off)
                require(state.port.extent_writes-before==1024,'Pool observer missed reset writes')
            else:
                require(before==state.port.extent_writes and all(not hooks.get(k,0) for k in
                        ('table_writes','table_reads','extent_writes','extent_reads')),'Control touched DMA')
            observed.update(m.packed([op,arg,gen,seq])+wire+response+j+bytes.fromhex(actual))
            require(observed.digest()==expected.digest(),'Rolling positive transcript differs')
            counts[str(op)]+=1
            log.write(json.dumps(dict(sequence=seq,operation=op,argument=arg,generation=gen,
                request_sha256=m.digest(wire),reply_sha256=m.digest(response),journal_sha256=m.digest(j),
                broker_sha256=actual,rolling_sha256=observed.hexdigest(),wall_ns=rc['wall_ns'],
                extent_writes=state.port.extent_writes-before))+'\n')
            if op==m.MCU_COMPLETE and (arg%128==127 or arg==1024) or op==m.CLOSE:
                checks[str(seq)]=memory.check()
                log.flush();os.fsync(log.fileno())
                save(out/f'tail-check-{seq}.json',dict(sequence=seq,generation=gen,session=arg,
                     pool_sha256=checks[str(seq)],rolling_sha256=observed.hexdigest(),terminal=False))
            if str(seq) in target['boundaries']:
                require(target['boundaries'][str(seq)]==dict(rolling_sha256=observed.hexdigest(),journal_sha256=m.digest(j)),
                        'Independently derived boundary differs')
    ref.closing(h,len(extents))
    ready,rc=engine.execute(m.READY_VENEER,[])
    require(ready==0 and rc['counts'].get('cold_ready_binding')==1 and counts==target['tail_counts'] and
            seq==target['terminal_sequence'] and observed.hexdigest()==target['rolling_sha256'],'Wrong CLOSE or terminal state')
    return dict(counts=dict(counts),terminal_sequence=seq,rolling_sha256=observed.hexdigest(),complete_pool_checks=checks,
                transcript_sha256=digest(out/'tail-rpc.jsonl'),all_extents_retained=True)


def run(args):
    require(args.profile in (0,1,2),'Invalid profile')
    require(storage.observe(ROOT)['host']['free_bytes']>=(12<<30)+(96<<20),'Insufficient output reserve')
    producer,t=inputs(args)
    _,rec,raw,plan,prefix=ref.cohort(args.profile)
    target=t['profiles'][args.profile]
    out=link.output_name(c.BASE,args.name);out.mkdir()
    helpers={n:digest(HERE/n) for n in ('published_boot_state.py','caller_peer.py','caller_trace.py','pool_lifecycle.py',
                                           'caller_tail_reference.py','full_caller_replay.py')}
    try:
        state=boot_state(args,scoped=True)
        require(state.plan==plan and state.spans==prefix['modeled_allocations'] and
                state.proof['manifest_sha256']==producer['checked_pair']['w1700k-npu-pair.json'],
                'Published boot differs from producer')
        classic,exe=ref.build(out)
        require(digest(exe)==t['host_oracle_sha256'],'New C oracle binary differs')
        hostdir=out/'host-reference';hostdir.mkdir()
        host,seq=ref.advance_to_activation(hostdir,classic,exe,raw,plan,prefix)
        okay=False
        try:
            es=prefix['rro_enrollment']['extents']
            active=peer.drive(state,out,raw,es,host.layout,'activation')
            save(out/'activation.json',active)
            positive=tail(state,active,raw,es,host,seq,target,out)
            okay=True
        finally:host.close(okay)
        require(all(digest(HERE/n)==pin for n,pin in helpers.items()) and inputs(args)[0]==producer,'Full replay inputs changed')
        save(out/'result.json',dict(format='w1700k-real-caller-positive-profile-v1',**state.proof,
            producer_sha256=args.producer_pin,reference_sha256=REFERENCE,caller_sha256=ref.CPIN,helpers=helpers,
            initialization=active,tail=positive,verified_positive_total=target['required_total'],modelled_mcu_completions=2050,
            full_positive_profile=True,independent_terminal_readback=False,physical_retirement=False,hardware=False))
        print('Completed producer-bound positive profile:',args.profile,digest(out/'result.json'),flush=True)
    except Exception as err:
        save(out/'failure.json',dict(passed=False,profile=args.profile,error=repr(err)))
        raise
    finally:subprocess.run(['sync','-f',out],check=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('producer','producer-pin','name','publication','publication-pin','adapter','adapter-pin'):
        p.add_argument('--'+k,required=True)
    p.add_argument('--profile',choices=range(3),type=int,required=True)
    run(p.parse_args())
