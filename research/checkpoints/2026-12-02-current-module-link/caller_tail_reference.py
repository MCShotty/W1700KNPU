"""Derive the entire post-activation reference from the compiled MT7996 caller and real C lifetime core."""
import argparse
from collections import Counter
import hashlib
import json
import os
import struct
import subprocess
from pathlib import Path

import caller_trace as c
from refresh_inputs import HERE, LOCK, ROOT, digest, link, path_under, read_pinned, require, save
from verify_pool_trace import Reader, broker, reply, reserve
import test_rro_wire_native_pair as m

CPIN='9b20205b32799b0479b210efce2ead9281cfd021f0e7932f17dda2e535936289'
CAPTURE='sync-9fdf-compiled-caller-a'


def build(out):
    classic,_=m.build_oracle(out)
    core=ROOT/'firmware/npu'
    src=ROOT/'tests/npu/fixtures/current_pool_rro_oracle.c'
    exe=out/'pool-oracle'
    subprocess.run(['clang','-std=c11','-O1','-Wall','-Wextra','-Werror','-fsanitize=address,undefined',
                    '-fno-sanitize-recover=all','-fno-omit-frame-pointer','-I',core,core/'rro-lifetime.c',
                    core/'rro-wire.c',src,'-o',exe],stdin=subprocess.DEVNULL,check=True,timeout=120)
    return classic,exe


def cohort(profile):
    doc,_=read_pinned(path_under(c.BASE,CAPTURE+'/caller.json'),CPIN)
    early,_=read_pinned(HERE/'SYNCED-START.json',c.START_PIN)
    require(doc['source_lock_sha256']==early['source_lock_sha256']==digest(LOCK) and
            doc['kernel_inputs_sha256']==c.AUTH,'Mismatched caller sources')
    pin=early['enrollment'][profile]['result_sha256']
    prefix,_=read_pinned(path_under(c.BASE,f'synced-9fdf-enroll-{profile}-a/result.json'),pin)
    t,_=read_pinned(path_under(c.BASE,'sync-9fdf-first-publish-a/result.json'),c.TEMPLATE)
    path=path_under(c.BASE,'sync-9fdf-first-publish-a/pool-plan.bin')
    require(digest(path)==t['lifecycle']['plan_sha256'],'Unbound published plan')
    plan=bytearray(path.read_bytes());struct.pack_into('<I',plan,36,profile)
    ext=prefix['rro_enrollment']['extents']
    require(reserve(prefix['modeled_pool_base'],prefix['pool_bytes'],prefix['modeled_allocations']+ext)==prefix['rro_enrollment']['reserved_bytes'],
            'Wrong current geometry')
    rec=doc['profiles'][profile]
    frame=path_under(c.BASE,CAPTURE+f'/caller-{profile}.bin')
    require(frame.stat().st_size==rec['trace_bytes']<=c.LIMIT and digest(frame)==rec['trace_sha256'] and
            m.digest(plan)==rec['plan_sha256'],'Caller changed')
    raw=frame.read_bytes()
    checks=c.check(raw,plan,ext,prefix['rro_open']['sequence']-1)
    require(all(rec[k]==v for k,v in checks.items()),'Compiled-caller replay differs')
    return doc,rec,raw,bytes(plan),prefix


def advance_to_activation(out,classic,exe,raw,plan,prefix):
    o=m.Oracle(classic,plan,out)
    open_seq=prefix['rro_open']['sequence']
    try:
        opened,open_journal=o.request(m.OPEN,open_seq)
        first=next(c.frames(raw))
        require(opened==first[3] and open_journal==first[4],'Divergent OPEN')
    finally:o.close(True)
    h=Reader(exe,o.layout,out)
    try:
        en=prefix['rro_enrollment'];seq=open_seq
        h.process.stdin.write(plan+m.packed([seq,*(s['dma'] for s in en['extents'])]))
        h.process.stdin.flush()
        chain=hashlib.sha256()
        for _ in en['extents']:
            seq+=1
            wire,j=h.read(256),h.read(h.layout['journal_bytes'])
            require(m.words(wire)[5:7]==[seq,m.ENROLL],'Wrong host enrollment')
            chain.update(wire+reply(wire)+j+bytes.fromhex(broker(h.layout,plan,j,seq)))
        require(chain.hexdigest()==en['rolling_sha256'],'Enrollment reference differs')
        for arg in range(129):
            seq+=1;h.request(m.PUBLISH,seq,arg)
        seq+=1;wire,j=h.request(m.HARDWARE,seq)
        final=next(frame for frame in c.frames(raw) if frame[1]==m.HARDWARE)
        require(seq==final[0] and wire==final[3] and j==final[4] and j==h.journal,
                'Batch and compiled-caller sequences do not converge at activation')
        return h,seq
    except BaseException:
        h.close(False)
        raise


def tail_steps():
    for gen in (1,2):
        for sid in range(1025):
            for op in (m.RESET,m.MCU_BEGIN,m.MCU_COMPLETE):
                yield op,sid,gen
    yield m.CLOSE,0,0


def record(h,op,arg,gen,plan,seq,chain):
    request,journal=h.request(op,seq,arg,gen)
    response=reply(request)
    state=broker(h.layout,plan,journal,seq)
    chain.update(m.packed([op,arg,gen,seq])+request+response+journal+bytes.fromhex(state))
    return request,response,journal,state


def closing(h,expected):
    def u(name):return struct.unpack_from('<I',h.journal,h.layout[name])[0]
    require(u('error_offset')==0 and u('phase_offset')==3 and u('allocated_offset')==expected and
            u('confirmed_offset')==129,'CLOSE did not leave the complete journal held')


def main(name):
    out=link.output_name(c.BASE,name)
    out.mkdir();classic,exe=build(out)
    results=[]
    for profile in range(3):
        _,rec,raw,plan,prefix=cohort(profile)
        d=out/f'profile-{profile}';d.mkdir()
        h,seq=advance_to_activation(d,classic,exe,raw,plan,prefix)
        okay=False
        try:
            active=m.digest(h.journal)
            require(active==rec['terminal_journal_sha256'],'Divergent checked host activation')
            chain=hashlib.sha256(bytes.fromhex(active));counts=Counter();frontiers={}
            for op,arg,gen in tail_steps():
                seq+=1;record(h,op,arg,gen,plan,seq,chain);counts[str(op)]+=1
                if op==m.MCU_COMPLETE and arg==1024 or op==m.CLOSE:
                    frontiers[str(seq)]=dict(rolling_sha256=chain.hexdigest(),journal_sha256=m.digest(h.journal))
            closing(h,len(prefix['rro_enrollment']['extents']))
            require(counts=={'5':2050,'6':2050,'7':2050,'8':1},'Incomplete tail')
            results.append(dict(profile=profile,activation_sequence=rec['terminal_sequence'],activation_journal_sha256=active,
                                caller_initialization_frames=rec['frames'],tail_counts=dict(counts),terminal_sequence=seq,
                                required_total=rec['frames']+sum(counts.values()),boundaries=frontiers,
                                rolling_sha256=chain.hexdigest(),close_keeps_allocations=True))
            okay=True
        finally:h.close(okay)
    require(sum(r['required_total'] for r in results)==19261,'Wrong three-profile total')
    save(out/'reference.json',dict(format='w1700k-current-rro-reference-v1',source_lock_sha256=digest(LOCK),
         caller_sha256=CPIN,kernel_inputs_sha256=c.AUTH,host_oracle_sha256=digest(exe),checker_sha256=digest(Path(__file__)),
         profiles=results,positive_total=19261,raw_firmware_executed=False,physical_mcu_results=False,hardware=False))
    print('Host reference, not a raw replay:',digest(out/'reference.json'))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--name',required=True)
    main(p.parse_args().name)
