"""Compile the rebased MT7996 initializer and compare its full traces with the prior oracle."""
import argparse
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

import link_radio as link
from link_radio import digest, get, path_under, read_pinned, require, save
import caller_trace as old
import caller_tail_reference as ref
import test_host_queue_publication as extract

ROOT = link.ROOT
PARENT = 'aafd8d59ae6b887569225aca1aa2270936dc280bae611b6439e430780a770d15'
PUBLISHED = '1a12477e2b6dacf3c018d750c33baa86d60ddf4431876ae4f4a95844339047f3'
FILES = ('mt7996/init.c', 'mt7996/mt7996.h', 'mt76.h')


def extracts(sources):
    h = sources['mt7996/mt7996.h']
    defs = [extract.macro(h,n) for n in old.MACROS]
    defs += [extract.declaration(h,'struct',n) for n in ('mt7996_wed_rro_addr','mt7996_rro_queue_regs_emi')]
    defs += [extract.declaration(sources['mt76.h'],'enum',n)
             for n in ('mt76_hwrro_mode','mt76_npu_rro_profile','mt76_npu_rro_role')]
    member = old.block(h,r'(?m)^\tstruct \{(?=\n\t\tstruct \{\n\t\t\tvoid \*ptr;\n\t\t\tdma_addr_t phy_addr;\n\t\t\} ba_bitmap)')
    require(h[h.index(member)+len(member):].startswith(' wed_rro;'),'Unexpected MT7996 RRO context')
    fields = [member+' wed_rro;']
    for n in ('npu_txd_addr','npu_rro_owned'):
        field, = re.findall(r'(?m)^\s*(?:dma_addr_t|bool) '+n+r'(?:\[[^\]]+\])?;',h)
        fields.append(field.strip())
    body='\n\n'.join(extract.function(sources['mt7996/init.c'],n) for n in ('mt7996_wed_rro_alloc','mt7996_wed_rro_init'))
    return {n:(v+'\n').encode() for n,v in [('caller-geometry.inc','\n'.join(defs)),
            ('caller-members.inc','\n'.join(fields)),('caller-production.inc',body)]}


def inputs():
    e,_ = read_pinned(link.HERE/'EVIDENCE.json',link.AUDIT)
    lockpin=e['source']['hashes']['firmware/source-lock.json']
    lock,_=read_pinned(ROOT/'firmware/source-lock.json',lockpin)
    s=get(link.link.SCRATCH,link.STAGE)
    kbase=s/'native/linux-airoha_an7581/linux-6.18.64'
    mt=get(s,'native-c/linux-airoha_an7581/mt76-2026.10.28~0936617d')
    table=path_under(s,'mt76-inputs.jsonl')
    require(digest(table)==e['source_trees']['mt76']['after']['sha256'],'Wrong prepared mt76 roster')
    rows=dict(json.loads(line) for line in table.read_text().splitlines())
    docs={n:path_under(mt,n) for n in FILES}
    require(all(rows[n]['kind']=='file' and digest(p)==rows[n]['sha256'] for n,p in docs.items()),'Prepared caller drift')
    cohort=get(old.BASE,'sync-9fdf-compiled-caller-a')
    prior,_=read_pinned(cohort/'caller.json',ref.CPIN)
    require(prior['source_lock_sha256']==PARENT and digest(old.FIXTURE)==prior['inputs']['fixture'] and
            all(digest(path_under(ROOT/'firmware/npu',n))==h for n,h in prior['inputs']['core'].items()),'Fixture/core drift')
    extracted=extracts({n:p.read_text() for n,p in docs.items()})
    require(all((cohort/n).read_bytes()==v for n,v in extracted.items()) and
            old.m.digest(extracted['caller-production.inc'][:-1])==prior['inputs']['extracted'],'Production fragments differ')
    config=path_under(s,'kernel-config/.config')
    require(digest(config)==e['kernel_config'] and lock['kernel']=='6.18.64','Wrong kernel config')
    pubdir=get(ROOT/'.local/npu-loader-publish-20261010','ff3d-loader-a')
    pub,_=read_pinned(pubdir/'result.json',PUBLISHED)
    provider=path_under(kbase,'drivers/net/ethernet/airoha/airoha_npu.c')
    require(pub['passed'] and pub['inputs'][str(provider.relative_to(ROOT))]==digest(provider) and
            all(digest(path_under(ROOT,n))==h for n,h in pub['inputs'].items()),'Wrong current loader')
    for n,h in pub['publication_output'].items():
        require(digest(path_under(pubdir/'nominal',n))==h,'Published image changed')
    dtb=path_under(s,'board-symbols.dtb')
    require(digest(dtb)==e['board_dtb']['sha256'],'Wrong compiled board DTB')
    return e,lockpin,prior,extracted,config,pubdir,{n:digest(p) for n,p in docs.items()}


def run(name):
    e,lockpin,prior,parts,config,pubdir,source=inputs()
    out=link.link.output_name(link.link.SCRATCH,name);out.mkdir()
    for n,v in parts.items(): (out/n).write_bytes(v)
    core=ROOT/'firmware/npu'
    cc=['clang','-std=gnu11','-O1','-g','-Wall','-Wextra','-Werror','-Wno-sign-compare','-Wno-unused-function',
        '-fsanitize=address,undefined','-fno-sanitize-recover=all','-fno-omit-frame-pointer','-I',out,'-I',core]
    wed='CONFIG_NET_MEDIATEK_SOC_WED=y' in config.read_text().splitlines()
    require(wed==prior['inputs']['kernel_config_wed'],'Changed selected WED config')
    if wed: cc.append('-DCONFIG_NET_MEDIATEK_SOC_WED')
    binary=out/'caller'
    with (out/'compile.log').open('xb') as log:
        subprocess.run([*cc,old.FIXTURE,core/'rro-lifetime.c',core/'rro-wire.c','-o',binary],check=True,
                       stdout=log,stderr=subprocess.STDOUT,timeout=180)
    early,_=read_pinned(old.HERE/'SYNCED-START.json',old.START_PIN)
    tdir=get(old.BASE,'sync-9fdf-first-publish-a')
    seed,_=read_pinned(tdir/'result.json',old.TEMPLATE)
    template=path_under(tdir,'pool-plan.bin')
    data=(pubdir/'nominal/DATA-published.bin').read_bytes()
    require(seed['source_lock_sha256']==early['source_lock_sha256']==PARENT and
            digest(template)==seed['lifecycle']['plan_sha256'] and
            seed['published_plan']==list(struct.unpack_from('<12I',data,0x6300)) and
            seed['code_sha256']==digest(pubdir/'nominal/CODE-copied.bin') and
            seed['published_data_sha256']==old.m.digest(data) and seed['board_dtb_sha256']==e['board_dtb']['sha256'],
            'Historical geometry fixture differs from current publication')
    env=dict(os.environ,ASAN_OPTIONS='detect_leaks=1:halt_on_error=1',UBSAN_OPTIONS='halt_on_error=1',
             LC_ALL='C')
    results=[]
    for p,row in enumerate(early['enrollment']):
        prefix,_=read_pinned(old.BASE/f'synced-9fdf-enroll-{p}-a/result.json',row['result_sha256'])
        require(prefix['profile']==p and prefix['source_lock_sha256']==PARENT and
                prefix['published_plan']==seed['published_plan'],'Wrong address fixture')
        plan=bytearray(template.read_bytes());struct.pack_into('<I',plan,36,p)
        ext=prefix['rro_enrollment']['extents'];start=prefix['rro_open']['sequence']-1
        payload=plan+old.m.packed([start,len(ext),*(x['dma'] for x in ext)])
        def invoke(mode,ordinal=0):
            return subprocess.run([binary,mode,str(ordinal)],input=payload,capture_output=True,env=env,
                                  check=True,timeout=90).stdout
        raw=invoke('trace');info=json.loads(invoke('check'))
        actual=old.check(raw,plan,ext,start);before=prior['profiles'][p]
        require(all(before[k]==v for k,v in actual.items()) and before['native']==info and
                info['hardware_calls']==info['dma_init_calls']==1,'Current trace or native behavior differs')
        (out/f'caller-{p}.bin').write_bytes(raw)
        faults=[]
        for test in before['controls']:
            ret=json.loads(invoke(test['fault'],test['ordinal']))
            observed=dict(fault=test['fault'],ordinal=test['ordinal'],**ret)
            require(observed==test and ret['rc']<0 and ret['hardware_calls']==ret['dma_init_calls']==0,
                    'Incorrect failure handling')
            faults.append(observed)
        results.append(dict(profile=p,plan_sha256=old.m.digest(plan),native=info,controls=faults,**actual))
    require(inputs()[1]==lockpin,'Caller source changed during test')
    save(out/'caller.json',dict(source_lock_sha256=lockpin,publication_sha256=PUBLISHED,board_dtb_sha256=e['board_dtb']['sha256'],
         source=source,fragments={n:old.m.digest(v) for n,v in parts.items()},binary_sha256=digest(binary),
         predecessor_comparison=ref.CPIN,profiles=results,framework_and_dma_placement_modeled=True,hardware=False))
    print('Verified current compiled caller:',digest(out/'caller.json'),[p['frames'] for p in results],flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('name')
    run(parser.parse_args().name)
