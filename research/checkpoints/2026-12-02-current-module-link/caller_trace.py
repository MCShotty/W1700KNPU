"""Capture the actual MT7996 initializer's ordered RRO wire requests and CPU preimages."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess

from refresh_inputs import HERE, LOCK, ROOT, current_evidence, digest, link, path_under, read_pinned, require, save
from test_memory_preflight import block
import test_host_queue_publication as extract
import test_rro_wire_native_pair as m

HEADER = struct.Struct('<6I')
MAGIC = 0x31435252
LIMIT = 20 << 20
FIXTURE = ROOT/'tests/npu/fixtures/synced_rro_caller.c'
AUTH = '228168b7758f0cb3183626cb5bb5a7e9165d60b9b528d784d9839e0d3d6d07a4'
START_PIN = '2bef74f0cc050c476986a6b292ea58566c6702f9272447f8092956cce1c7f4b8'
TEMPLATE = '94ed851601285b371df7eed3a03bb6f69e9d64bbe97a5c597277dd86e4964bd5'
BASE=ROOT/'.local/npu-current-package-stage'
MACROS=('MT7996_RRO_MAX_SESSION','MT7996_RRO_WINDOW_MAX_LEN','MT7996_RRO_ADDR_ELEM_LEN',
        'MT7996_RRO_BA_BITMAP_LEN','MT7996_RRO_BA_BITMAP_CR_SIZE','MT7996_RRO_BA_BITMAP_SESSION_SIZE',
        'MT7996_RRO_WINDOW_MAX_SIZE','MT7996_RRO_MSDU_PG_CR_CNT','MT7996_RRO_MSDU_PG_SIZE_PER_CR',
        'MT7996_MAX_RRO_RRS_RING','MT7996_RRO_MSDU_PG_HASH_SIZE','WED_RRO_ADDR_SIGNATURE_MASK','MT7996_NPU_TXD_SIZE')


def build(out):
    e=current_evidence()
    k=path_under(link.SCRATCH,'synced-9fdf-kernel-b',directory=True)
    inputs,_=read_pinned(k/'inputs.json',AUTH)
    require(inputs['source_lock_sha256']==e['source_lock_sha256'],'Wrong source lock')
    mt=path_under(ROOT,inputs['paths']['mt76'],directory=True)
    table=path_under(k,'mt76-inputs.jsonl')
    require(digest(table)==inputs['source_trees']['mt76']['sha256'],'Wrong mt76 source roster')
    rows=dict(json.loads(l) for l in table.read_text().splitlines())
    sources={}
    for n in ('mt7996/mt7996.h','mt76.h','mt7996/init.c'):
        f=path_under(mt,n)
        require(rows[n]['kind']=='file' and digest(f)==rows[n]['sha256'],'Initializer source drift: '+n)
        sources[n]=f.read_text()
    h,mt76=sources['mt7996/mt7996.h'],sources['mt76.h']
    defs=[extract.macro(h,name) for name in MACROS]
    defs.extend(extract.declaration(h,'struct',name) for name in ('mt7996_wed_rro_addr','mt7996_rro_queue_regs_emi'))
    defs.extend(extract.declaration(mt76,'enum',name) for name in ('mt76_hwrro_mode','mt76_npu_rro_profile','mt76_npu_rro_role'))
    member=block(h,r'(?m)^\tstruct \{(?=\n\t\tstruct \{\n\t\t\tvoid \*ptr;\n\t\t\tdma_addr_t phy_addr;\n\t\t\} ba_bitmap)')
    require(h[h.index(member)+len(member):].startswith(' wed_rro;'),'Unknown RRO context')
    fields=[member+' wed_rro;']
    for n in ('npu_txd_addr','npu_rro_owned'):
        field,=re.findall(r'(?m)^\s*(?:dma_addr_t|bool) '+n+r'(?:\[[^\]]+\])?;',h)
        fields.append(field.strip())
    (out/'caller-geometry.inc').write_text('\n'.join(defs)+'\n')
    (out/'caller-members.inc').write_text('\n'.join(fields)+'\n')
    functions='\n\n'.join(extract.function(sources['mt7996/init.c'],n) for n in ('mt7996_wed_rro_alloc','mt7996_wed_rro_init'))
    (out/'caller-production.inc').write_text(functions+'\n')
    core=ROOT/'firmware/npu'
    flags=['clang','-std=gnu11','-O1','-g','-Wall','-Wextra','-Werror','-Wno-sign-compare','-Wno-unused-function',
           '-fsanitize=address,undefined','-fno-sanitize-recover=all','-fno-omit-frame-pointer','-I',out,'-I',core]
    config=path_under(k,'kbuild/.config')
    require(digest(config)==inputs['config_sha256'],'Wrong kernel configuration')
    wed='CONFIG_NET_MEDIATEK_SOC_WED=y' in config.read_text().splitlines()
    if wed:
        flags.append('-DCONFIG_NET_MEDIATEK_SOC_WED')
    binary=out/'caller'
    with (out/'caller-build.log').open('xb') as log:
        subprocess.run([*flags,FIXTURE,core/'rro-lifetime.c',core/'rro-wire.c','-o',binary],check=True,
                       stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,timeout=180)
    return binary,dict(mt76={n:rows[n]['sha256'] for n in sources},fixture=digest(FIXTURE),
                       extracted=m.digest(functions.encode()),binary=digest(binary),kernel_config_wed=wed,
                       core={n:digest(core/n) for n in ('rro-lifetime.c','rro-wire.c','rro-lifetime.h','rro-wire.h')})


def frames(raw):
    require(0 < len(raw) <= LIMIT,'Caller transcript outside bound')
    pos=0
    while pos<len(raw):
        require(pos+HEADER.size<=len(raw),'Short caller header')
        tag,seq,op,arg,n,jsize=HEADER.unpack_from(raw,pos)
        require(tag==MAGIC and jsize==30356 and n in (0,8192,65536),'Wrong caller frame header')
        p=pos+HEADER.size
        pos=p+256+jsize+n
        require(pos<=len(raw),'Truncated caller frame')
        yield seq,op,arg,raw[p:p+256],raw[p+256:p+256+jsize],raw[p+256+jsize:pos]


def ordering(extents):
    yield m.OPEN,0
    for i,s in enumerate(extents):
        yield m.ENROLL,i
        if s['role']==1:
            yield m.PUBLISH,s['index']
        elif s['role']==5:
            yield m.PUBLISH,128
            yield m.HARDWARE,0


def check(raw,plan,extents,start):
    first=None
    enrolled=pubs=0
    for i,((seq,op,arg,wire,j,prefill),pair) in enumerate(zip(frames(raw),ordering(extents),strict=True)):
        require((op,arg)==pair and seq==start+i+1 and m.words(wire)[:8]==[0x3f,2,0x3151524e,1,256,seq,op,0],
                'Wrong compiled caller ordering or packet')
        if op==m.OPEN:
            require(wire[32:248]==plan,'Wrong OPEN plan')
        if op==m.ENROLL:
            enrolled+=1
        if op==m.PUBLISH:
            if first is None: first=(seq,enrolled)
            pubs+=1
            size=8192 if arg==128 else 65536
            require(prefill==m.pattern(size,0),'Wrong CPU-initialized descriptor preimage')
        else:
            require(not prefill,'Metadata operation supplied DMA prefill')
    require(enrolled==len(extents) and pubs==129 and first is not None and op==m.HARDWARE,'Incomplete caller')
    return dict(frames=i+1,enrolled=enrolled,published=pubs,first_publish_sequence=first[0],
                allocated_at_first=first[1],terminal_sequence=seq,terminal_journal_sha256=m.digest(j),
                trace_sha256=m.digest(raw),trace_bytes=len(raw))


def run(name):
    evidence=current_evidence()
    out=link.output_name(BASE,name)
    out.mkdir()
    binary,inputs=build(out)
    template=path_under(BASE,'sync-9fdf-first-publish-a',directory=True)
    t,_=read_pinned(template/'result.json',TEMPLATE)
    pp=path_under(template,'pool-plan.bin')
    require(digest(pp)==t['lifecycle']['plan_sha256'],'Wrong current-board plan')
    early,_=read_pinned(HERE/'SYNCED-START.json',START_PIN)
    records=[]
    env=dict(os.environ,ASAN_OPTIONS='detect_leaks=1:halt_on_error=1',UBSAN_OPTIONS='halt_on_error=1')
    for p,row in enumerate(early['enrollment']):
        base=path_under(BASE,f'synced-9fdf-enroll-{p}-a',directory=True)
        r,_=read_pinned(base/'result.json',row['result_sha256'])
        require(r['profile']==p and r['source_lock_sha256']==evidence['source_lock_sha256'] and
                r['publication_sha256']==t['publication_sha256'] and r['published_plan']==t['published_plan'],
                'Cross-profile input mismatch')
        plan=bytearray(pp.read_bytes())
        struct.pack_into('<I',plan,36,p)
        extents=r['rro_enrollment']['extents']
        start=r['rro_open']['sequence']-1
        args=plan+m.packed([start,len(extents),*(s['dma'] for s in extents)])
        def invoke(mode,i=0):
            v=subprocess.run([binary,mode,str(i)],input=args,capture_output=True,env=env,timeout=90)
            require(v.returncode==0,'Compiled initializer '+mode+': '+v.stderr.decode(errors='replace')[-800:])
            return v.stdout
        info=json.loads(invoke('check'))
        trace=invoke('trace')
        result=check(trace,plan,extents,start)
        require(info['frames']==result['frames'] and info['hardware_calls']==info['dma_init_calls']==1 and
                info['first_publish_sequence']==result['first_publish_sequence'],'Host summary differs')
        (out/f'caller-{p}.bin').write_bytes(trace)
        faults=[]
        for key,ordinal in [('open',0),('worker',0),('alloc',0),('alloc',len(extents)-1),('publish',0),('publish',128)]:
            bad=json.loads(invoke(key,ordinal))
            require(bad['rc']<0 and bad['hardware_calls']==bad['dma_init_calls']==0,'Initialization continued after failure')
            faults.append(dict(fault=key,ordinal=ordinal,**bad))
        records.append(dict(profile=p,plan_sha256=m.digest(plan),native=info,controls=faults,**result))
    save(out/'caller.json',dict(source_lock_sha256=digest(LOCK),kernel_inputs_sha256=AUTH,inputs=inputs,
         profiles=records,source_executed=True,model='framework, provider bridge, DMA placement and hardware registers',
         raw_rv32=False,hardware=False))
    print('Compiled MT7996 caller:',digest(out/'caller.json'),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--name',required=True)
    run(parser.parse_args().name)
