"""Independently reconstruct a published-pool transcript using freshly compiled C oracles, without running RV32."""
import argparse
from collections import Counter
from itertools import islice
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

from refresh_inputs import LOCAL_CHECKS, LOCK, ROOT, current_evidence, digest, path_under, read_pinned, require
from npu_replay_proof import recipe
from verify_npu_coherent_window import fixed_reservations, placement_conflicts, verify_dtb
import test_rro_wire_native_pair as m

BASE = ROOT/'.local/npu-current-package-stage'


def reserve(base, capacity, spans):
    used = set()
    for s in spans:
        pages = 1 << (((s['bytes'] + 4095)//4096)-1).bit_length()
        require(0 < s['bytes'] <= capacity and s['reserved'] == 4096*pages, 'Bad allocation order')
        first = next((i for i in range(0,capacity//4096-pages+1,pages) if used.isdisjoint(range(i,i+pages))),None)
        require(first is not None and base+4096*first == s['dma'], 'Allocation is not the first aligned free extent')
        used.update(range(first,first+pages))
    return len(used)*4096


def reply(wire):
    fields = m.words(wire)
    require(fields[2] == 0x3151524e and fields[7] == 0, 'Malformed oracle request')
    fields[2] = 0x3152524e
    return m.packed(fields)


def broker(layout,plan,journal,seq):
    require((layout['plan_offset'],layout['owner_offset'],layout['session_bytes']) == (16,232,30588) and
            len(plan)==216 and len(journal)==30356, 'Unexpected layout')
    return m.digest(m.packed([layout['session_magic'],0,0,seq])+plan+journal)


def pool_digest(memory):
    h=hashlib.sha256()
    for addr,data in sorted(memory.items()):
        h.update(struct.pack('<II',addr,len(data)))
        h.update(data)
    return h.hexdigest()


def schedule(profile,phase):
    for op,arg,gen in recipe(profile):
        if op < m.PUBLISH:
            continue
        if phase == 'first' and (op != m.PUBLISH or arg != 0):
            continue
        if phase == 'pilot' and op in (m.RESET,m.MCU_BEGIN,m.MCU_COMPLETE) and arg not in (0,1024):
            continue
        yield op,arg,gen


def check_actions(stream, h, profile, phase, prior_hash, plan, seq, memory, mailbox, extents, snapshots, *, prefix_count=None):
    rolling=hashlib.sha256(bytes.fromhex(prior_hash))
    counts, actual = Counter(), {}
    steps=schedule(profile,phase)
    if prefix_count is not None:
        require(type(prefix_count) is int and 0<prefix_count<129, 'Expected an incomplete publication prefix')
        steps=islice(steps,prefix_count)
    for (op,arg,gen),line in zip(steps,stream,strict=True):
        seq += 1
        wire,journal = h.request(op,seq,arg,gen)
        ack = reply(wire)
        state = broker(h.layout,plan,journal,seq)
        rolling.update(m.packed([op,arg,gen,seq])+wire+ack+journal+bytes.fromhex(state))
        x=json.loads(line)
        require((x['operation'],x['argument'],x['generation'],x['sequence']) == (op,arg,gen,seq)
                and x['request_sha256'] == m.digest(wire) and x['reply_sha256']==m.digest(ack)
                and x['journal_sha256']==m.digest(journal) and x['broker_sha256']==state and
                x['rolling_sha256']==rolling.hexdigest() and x['wall_ns']>0, 'RPC transcript differs at '+str(seq))
        memory[mailbox][:256]=ack
        required=(0,0,0,0)
        if op in (m.PUBLISH,m.RESET):
            ordinal=arg if op==m.PUBLISH else (128 if arg==1024 else arg//8)
            role,idx=(5,0) if ordinal==128 else (1,ordinal)
            extent,=(s for s in extents if (s['role'],s['index'])==(role,idx))
            ptr=(extent['dma'] & 0x3fffffff) | 0x40000000
            n=8192 if op==m.RESET or ordinal==128 else 65536
            off=(arg%8)*8192 if op==m.RESET and ordinal!=128 else 0
            require(off+n<=extent['bytes'], 'Bad journal geometry')
            init=0x35 if op==m.RESET else 0xa5 if ordinal==128 else 0
            expected=bytearray([init])*n
            expected[7::8]=b'\xff'*(n//8)
            memory[ptr][off:off+n]=expected
            events=24576 if n==65536 else 1024
            required=(int(op==m.PUBLISH),2,events,events)
        keys=('table_writes','table_reads','extent_writes','extent_reads')
        require(x['memory_counts']==dict(zip(keys,required,strict=True)), 'Wrong native I/O counts')
        if op==m.PUBLISH and arg in (0,128) or op in (m.HARDWARE,m.CLOSE) or op==m.MCU_COMPLETE and arg==1024:
            actual[str(seq)]=pool_digest(memory)
        counts[str(op)]+=1
    require(actual==snapshots,'Complete retained pool differs')
    return rolling.hexdigest(),counts,len(actual)


class Reader(m.Oracle):
    def __init__(self,binary,layout,work):
        self.layout=layout
        self.log=(work/'lifecycle-check.log').open('xb')
        self.process=subprocess.Popen([binary,'lifecycle'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
            stderr=self.log,bufsize=0,env=dict(os.environ,ASAN_OPTIONS='detect_leaks=1:halt_on_error=1',
            UBSAN_OPTIONS='halt_on_error=1'),preexec_fn=m.no_core)


def verify(args):
    e=current_evidence()
    root=path_under(BASE,args.run,directory=True)
    r,_=read_pinned(path_under(root,'result.json'),args.result_pin)
    template=path_under(BASE,args.template or args.run,directory=True)
    t,_=read_pinned(path_under(template,'result.json'),args.template_pin or args.result_pin)
    profile=r['profile']
    require(profile in (0,1,2) and r['source_lock_sha256']==t['source_lock_sha256']==digest(LOCK) and
            r['publication_sha256']==t['publication_sha256'] and r['board_dtb_sha256']==t['board_dtb_sha256']
            and r['manifest_sha256']==e['firmware_install']['manifest_sha256']
            and r['raw_reset'] is True and r['synthetic_postload_plan_writes'] is False and r['harts_parked']==8,
            'Wrong raw boot authority')
    pp=path_under(template,'pool-plan.bin')
    require(t['lifecycle']['plan_sha256']==digest(pp),'Wrong captured plan')
    plan=bytearray(pp.read_bytes())
    struct.pack_into('<I',plan,36,profile)
    base=r['modeled_pool_base']
    cold=r['modeled_allocations']
    en=r['rro_enrollment']
    extents=en['extents']
    dtb=path_under(ROOT,Path(LOCAL_CHECKS)/'board.dtb')
    dt=verify_dtb(dtb)
    window=dt['pool_window']
    require(dt['dtb_sha256']==r['board_dtb_sha256'] and dt['pool_size']==r['pool_bytes']==16<<20 and
            base==cold[0]['dma']==r['published_plan'][10] and window[0]<=base<=window[1]-dt['pool_size'] and
            base%dt['pool_alignment']==0 and not placement_conflicts(base,dt['pool_size'],fixed_reservations(dtb)),
            'Not a valid modeled board placement')
    require([s['role'] for s in cold]==['mailbox']*8+['rx_event']+['tx']*6 and
            m.words(plan)[10:]==[v for i in (*range(8),*range(9,15),8) for v in (cold[i]['dma'],cold[i]['bytes'])]+
            r['published_plan']+[0x20000000,0x100000] and reserve(base,r['pool_bytes'],cold+extents)==en['reserved_bytes'],
            'Cold plan or reservation trace differs')
    ef=path_under(root,'enrollment.jsonl')
    require(digest(ef)==args.enrollment_pin,'Unbound enrollment transcript')
    with TemporaryDirectory(dir=BASE) as tmp:
        work=Path(tmp)
        binary,_=m.build_oracle(work)
        o=m.Oracle(binary,plan,work)
        start=r['rro_open']['sequence']
        try:
            _,j=o.request(m.OPEN,start)
            require(m.digest(j)==r['rro_open']['journal_sha256'] and broker(o.layout,plan,j,start)==r['rro_open']['broker_sha256'],
                    'Captured plan does not reproduce OPEN')
        finally:
            o.close(True)
        core=ROOT/'firmware/npu'
        src=ROOT/'tests/npu/fixtures/current_pool_rro_oracle.c'
        helper=work/'pool-oracle'
        subprocess.run(['clang','-std=c11','-O1','-Wall','-Wextra','-Werror','-fsanitize=address,undefined',
                        '-fno-sanitize-recover=all','-fno-omit-frame-pointer','-I',core,core/'rro-lifetime.c',
                        core/'rro-wire.c',src,'-o',helper],stdin=subprocess.DEVNULL,check=True,timeout=120)
        geometry=m.words(subprocess.check_output([helper,'geometry'],input=plan,timeout=30))
        n,size=geometry[:2]
        require(n==en['operations']==(137 if profile==2 else 139) and size==en['journal_bytes_per_frame'] and
                geometry[2:]==[v for s in extents for v in (s['role'],s['index'],s['bytes'])] and
                en['first_sequence']==start+1 and en['last_sequence']==start+n,'Bad enrollment geometry or count')
        h=Reader(helper,o.layout,work)
        okay=False
        phase,act,checks='enroll',{},0
        try:
            h.process.stdin.write(plan+m.packed([start,*(s['dma'] for s in extents)]))
            h.process.stdin.flush()
            chain=hashlib.sha256()
            with ef.open() as lines:
                for i,(s,line) in enumerate(zip(extents,lines,strict=True)):
                    seq=start+i+1
                    wire,journal=h.read(256),h.read(size)
                    require(m.words(wire)[5:7]==[seq,m.ENROLL],'Host enrollment ordering')
                    b=broker(h.layout,plan,journal,seq)
                    chain.update(wire+reply(wire)+journal+bytes.fromhex(b))
                    require(json.loads(line)==dict(ordinal=i,sequence=seq,extent=s,broker_sha256=b,
                            rolling_sha256=chain.hexdigest()),'ENROLL differs at '+str(i))
            final=chain.hexdigest()
            require(final==en['rolling_sha256'] and en['host_mailbox_overlap_refused'] is True and
                    en['extent_writes_during_enrollment']==0,'Bad terminal enrollment')
            lc=r.get('lifecycle')
            if lc:
                phase=lc['phase']
                trace=path_under(root,'lifecycle.jsonl')
                require(phase in ('first','pilot','full') and lc['enrollment_transcript_sha256']==digest(ef) and
                        lc['transcript_sha256']==digest(trace) and lc['plan_sha256']==m.digest(plan) and
                        lc['host_oracle_sha256']==digest(helper),'Unbound lifecycle inputs')
                memory={((s['dma']&0x3fffffff)|0x40000000):bytearray([0 if s in cold else 0xa5])*s['reserved']
                        for s in cold+extents}
                with trace.open() as stream:
                    final,act,checks=check_actions(stream,h,profile,phase,final,plan,start+n,memory,
                                ((base&0x3fffffff)|0x40000000),extents,lc['memory_checks'])
                require(dict(act)==lc['counts'] and final==lc['rolling_sha256'] and
                        lc['full_positive_profile']==(phase=='full') and lc['modeled_mcu_completions']==act.get(str(m.MCU_COMPLETE),0),
                        'Wrong terminal lifecycle')
            okay=True
        finally:
            h.close(okay)
    return dict(profile=profile,phase=phase,result_sha256=args.result_pin,enrollment_sha256=args.enrollment_pin,
                enrolled=n,actions=dict(act),complete_pool_comparisons=checks,rolling_sha256=final,
                firmware_executed_by_verifier=False,hardware=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('run','result-pin','enrollment-pin'):
        p.add_argument('--'+key,required=True)
    p.add_argument('--template')
    p.add_argument('--template-pin')
    print(json.dumps(verify(p.parse_args()),indent=2))
