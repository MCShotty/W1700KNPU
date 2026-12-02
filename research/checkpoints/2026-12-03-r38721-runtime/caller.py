"""Compile the actual selected MT7996 RRO initializer and capture all three caller variants."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

from publication import AREA, CONFIG, HISTORY, HOST, KERNEL_C, LOCK, MANIFEST, NATIVE, OLD_PUB, PAIR, PAIR_PIN, SAFE, SCRATCH, SRC
from publication import digest, known, need, room, save
sys.path.insert(0,str(HOST/'research/checkpoints/2026-12-02-upstream-band-bypass'))
import capture_caller as cap

OLD_CALL='93f50a679bcb278b21578b271d55d1eeec544ccff80cd07cdc98d590cf65c6ec'
PUBLISHED='3fca3d53181c72afe7b1b7a23216aa4b2637a4c4137d1a3e536fae7bce2e4050'
NATIVE_PIN='4e61acd460c39d0cd6c6629ad3a54a7262a86322338315bc367eb7c006155bfa'
BOARD='31a060d7fd6aa21689a8b9475589b47e6a2268c1245c518536325b14b761e081'
KDIR=NATIVE/'board-native/linux-airoha_an7581/linux-6.18.64'
MT=NATIVE/'mt76-native-c/linux-airoha_an7581/mt76-2026.10.28~0936617d'


def publication():
    pair=AREA/'current-pair-a';now=AREA/'provider-b/fixtures/selected-loader'
    stage=json.loads(known(pair/'result.json',PAIR_PIN).read_bytes())
    actual=json.loads(known(now/'result.json',PUBLISHED).read_bytes())
    old=json.loads(known(HISTORY/'ff3d-loader-a/result.json',OLD_PUB).read_bytes())
    known(SRC/'firmware/source-lock.json',LOCK);known(HOST/'firmware/source-lock.json',LOCK)
    for n,pin in actual['inputs'].items():
        path=HOST/n
        if path.is_relative_to(PAIR):path=pair/'logical/checked-pair'/path.relative_to(PAIR)
        known(path,pin)
    need(stage['source_lock_sha256']==LOCK and actual['passed'] and old['cases']==actual['cases'] and len(actual['cases'])==60
         and actual['publication_output']==old['publication_output'] and actual['cases'][0]['published'] is True and
         [(r['name'],r['case'],r['exit_code']) for r in actual['rejected_mutants']]==
         [(r['name'],r['case'],r['exit_code']) for r in old['rejected_mutants']] and len(actual['rejected_mutants'])==8,
         'Wrong selected C publication or failure controls')
    for n,pin in actual['publication_output'].items():known(now/'nominal'/n,pin)
    return now/'nominal',actual


def compile_dtb(out):
    tree=SRC/'.build/openwrt-ubi2-20261203-e5a5';known(tree/'.config',CONFIG);d=tree/'target/linux/airoha/dts'
    pp=out/'board.pp';dt=out/'board.dtb'
    subprocess.run(['cpp','-nostdinc','-x','assembler-with-cpp','-I',d,'-I',d/'include','-I',KDIR/'include',
                    '-I',KDIR/'scripts/dtc/include-prefixes','-undef','-D__DTS__','-o',pp,d/'an7581-w1700k-ubi.dts'],check=True)
    subprocess.run(['dtc','-I','dts','-O','dtb','-@','-i',d,'-o',dt,pp],stderr=subprocess.PIPE,check=True)
    known(dt,BOARD);return dt


def predecessor_inputs(p):
    start=json.loads(known(cap.old.HERE/'SYNCED-START.json',cap.old.START_PIN).read_bytes())
    ref=json.loads(known(cap.old.BASE/'sync-9fdf-first-publish-a/result.json',cap.old.TEMPLATE).read_bytes())
    geom=json.loads(known(cap.old.BASE/f'synced-9fdf-enroll-{p}-a/result.json',start['enrollment'][p]['result_sha256']).read_bytes())
    need(geom['profile']==p and start['source_lock_sha256']==ref['source_lock_sha256']==geom['source_lock_sha256']==cap.PARENT,
         'Wrong historical address model')
    template=known(cap.old.BASE/'sync-9fdf-first-publish-a/pool-plan.bin',ref['lifecycle']['plan_sha256'])
    return ref,geom,template


def run(name,wait):
    need(SAFE.fullmatch(name),'Invalid caller run');budget=room(wait);pub,ld=publication()
    proof=json.loads(known(SRC/'research/checkpoints/2026-12-03-upstream-realtek/NATIVE.json',NATIVE_PIN).read_bytes())
    before=json.loads(known(SCRATCH/'ff3d-compiled-caller-a/caller.json',OLD_CALL).read_bytes())
    need(proof['source_lock_sha256']==LOCK and not proof['prepared']['mt76']['changed_other'],'Wrong native caller source')
    table=known(KERNEL_C/'mt76-inputs.jsonl',proof['prepared']['mt76']['before']['sha256'])
    expected=dict(json.loads(line) for line in table.read_text().splitlines());sources={}
    for n in cap.FILES:sources[n]=known(MT/n,expected[n]['sha256']).read_text()
    parts=cap.extracts(sources);need({n:cap.old.m.digest(v) for n,v in parts.items()}==before['fragments'],'Caller fragments differ')
    out=AREA/name;out.mkdir(mode=0o700);save(out/'admission.json',budget);compile_dtb(out)
    for n,value in parts.items():(out/n).write_bytes(value)
    core=SRC/'firmware/npu';fixture=SRC/'tests/npu/fixtures/synced_rro_caller.c';bin=out/'caller'
    cfg=known(NATIVE/'e5a5-package-abi-a/config-obj/.config','97646c6b9504d1853cae468973e40e9807e848913ca9afb64a60e51af44c7af0')
    native_src=[fixture,core/'rro-lifetime.c',core/'rro-wire.c']
    cc=['clang','-std=gnu11','-O1','-g','-Wall','-Wextra','-Werror','-Wno-sign-compare','-Wno-unused-function',
        '-fsanitize=address,undefined','-fno-sanitize-recover=all','-fno-omit-frame-pointer','-I',out,'-I',core]
    if 'CONFIG_NET_MEDIATEK_SOC_WED=y' in cfg.read_text().splitlines():cc+=['-DCONFIG_NET_MEDIATEK_SOC_WED']
    with (out/'build.log').open('xb') as log:
        subprocess.run([*cc,*native_src,'-o',bin],check=True,stdout=log,stderr=subprocess.STDOUT,timeout=120)
    data=(pub/'DATA-published.bin').read_bytes();results=[]
    env=dict(os.environ,ASAN_OPTIONS='detect_leaks=1:halt_on_error=1',UBSAN_OPTIONS='halt_on_error=1',LC_ALL='C')
    for p,prior in enumerate(before['profiles']):
        seed,geom,template=predecessor_inputs(p)
        need(prior['profile']==p and seed['published_plan']==geom['published_plan']==list(struct.unpack_from('<12I',data,0x6300))
             and seed['code_sha256']==ld['publication_output']['CODE-copied.bin'] and
             seed['published_data_sha256']==ld['publication_output']['DATA-published.bin'] and seed['board_dtb_sha256']==BOARD,
             'Historical geometry does not match the new actual loader/board')
        plan=bytearray(template.read_bytes());struct.pack_into('<I',plan,36,p)
        ext=geom['rro_enrollment']['extents'];start=geom['rro_open']['sequence']-1
        payload=plan+cap.old.m.packed([start,len(ext),*(r['dma'] for r in ext)])
        def call(mode,ordinal=0):
            return subprocess.run([bin,mode,str(ordinal)],env=env,input=payload,capture_output=True,check=True,timeout=90).stdout
        trace=call('trace');info=json.loads(call('check'));actual=cap.old.check(trace,plan,ext,start)
        need(all(prior[k]==v for k,v in actual.items()) and prior['native']==info and info['hardware_calls']==info['dma_init_calls']==1,
             'Changed emitted frame, host prefill or call order')
        (out/f'caller-{p}.bin').write_bytes(trace);controls=[]
        for row in prior['controls']:
            seen=dict(fault=row['fault'],ordinal=row['ordinal'],**json.loads(call(row['fault'],row['ordinal'])))
            need(seen==row and seen['rc']<0 and seen['hardware_calls']==seen['dma_init_calls']==0,'Failure advanced hardware');controls.append(seen)
        results.append(dict(profile=p,plan_sha256=cap.old.m.digest(plan),native=info,controls=controls,**actual))
    publication()
    save(out/'result.json',dict(source_lock_sha256=LOCK,pair_sha256=PAIR_PIN,publication_sha256=PUBLISHED,board_dtb_sha256=BOARD,
         source={n:digest(MT/n) for n in sources},compiled={n.name:digest(n) for n in native_src},fragments=before['fragments'],
         executable_sha256=digest(bin),profiles=results,placement_and_transport_modeled=True,radio_module_executed=False,hardware=False))
    print('Actual compiled callers:',digest(out/'result.json'),[p['frames'] for p in results],flush=True)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('name');cli.add_argument('--wait-admission',type=int,default=0)
    a=cli.parse_args();need(0<=a.wait_admission<=900,'Invalid wait');run(a.name,a.wait_admission)
