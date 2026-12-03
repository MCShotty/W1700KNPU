"""Qualify actual fresh-reset receipts separately from the diagnostic transcripts."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shlex
import struct
import subprocess
import sys

from build import AREA,HERE,PARENT,PARENT_CORE,PARENT_LOCK,PATCH,PATCH_PIN,ROOT,old,pkg
OLD=HERE.parent/'2026-12-03-tx6p1-radio-response'
sys.path.insert(0,str(OLD))
from check_abi import CC,COMMAND
from crosscheck import REPLAY,runtime_binding
from rom_asset import digest,need
from wm_input import WM
from retire_witness import verify
from window_check import window_check

CORE='bf4234e280df22b7a7db0bd1e649dc4e19a0106aa76b431728051c464a963d89'
LOCK='644bab4d1a756a99484ce1842a1834a3f3379b8bf78e6814400061e758c3c1ee'
WIRE='04a72fe99c0e52b68c6666f8403d04b906eaa791cdef3b2ca01e75d51e885fa9'
LOAD=lambda p:json.loads(p.read_bytes())


def layout():
    cmd=old.M/'.npu.o.cmd'
    need(digest(cmd)==COMMAND,'Wrong recorded compiler options')
    args=shlex.split(cmd.read_text().splitlines()[0].split(' := ',1)[1])
    need(digest(Path(args[0]))==CC and args[-4:]==['-c','-o','npu.o','npu.c'],'Wrong cross compiler')
    flags=[v for v in args[:-4] if not v.startswith('-Wp,-MMD,')]
    subprocess.run([*flags,'-fsyntax-only',HERE/'layout.c'],cwd=old.M,check=True,timeout=90,
                   env={**os.environ,'STAGING_DIR':str(old.S/'current-2cca-radio-a/work/stage')})
    return dict(source=digest(HERE/'layout.c'),compiler=CC,result='pass')


def review():
    f=ROOT/'.local/maintenance-disk-20261203/dec04-retire-witness-worker.json'
    r=LOAD(f)
    need((r['model'],r['effort'],r['status'])==('gpt-6.2-sol','max','completed')
         and '/root/tests' in r['agents'],'Missing API delivery')
    files=json.loads(r['answer'])
    need(set(files)=={'retire_witness.py','test_retire_witness.py'},'Wrong worker files')
    for name,src in files.items():
        need(src.rstrip('\n')==(HERE/name).read_text().rstrip('\n'),'Reviewed worker source differs')
    return dict(model=r['model'],effort=r['effort'],children=len(r['agents'])-1,
                files={name:digest(HERE/name) for name in files})


def qualify(split,stationary):
    lock=ROOT/'firmware/source-lock.json';config=ROOT/'firmware/build.config'
    need(digest(lock)==LOCK and digest(PATCH)==PATCH_PIN,'Wrong active FWDL patch')
    prev=pkg.git(ROOT,'show',PARENT+':firmware/source-lock.json')
    need(sha256(prev).hexdigest()==PARENT_LOCK and json.loads(prev)['checked_npu_pair']==LOAD(lock)['checked_npu_pair'],
         'Paired NPU firmware changed')
    build=LOAD(AREA/'core-a/result.json');pack=LOAD(AREA/'apk-c/result.json')
    need(build['parent']==PARENT_CORE and build['corrected']==build['repeat']==CORE==digest(AREA/'core-a/mt76.ko')
         and build['patch']==PATCH_PIN and build['lock']==pack['source_lock']==LOCK and build['change']==['./dma.o'],
         'Wrong module build or package provenance')
    need(pack['parent']['module']==PARENT_CORE and pack['selected']['module']==CORE and
         pack['selected']['version'].endswith('-r4') and pack['parent']['version'].endswith('-r3') and
         pack['parent']['depends']==pack['selected']['depends'] and pack['export']['defconfig']==digest(config),
         'Unqualified package transition')
    apk,=(AREA/'apk-c/selected').rglob(pack['selected']['archive'])
    installed,=(AREA/'apk-c/selected/extract').rglob('mt76.ko')
    need(digest(apk)==pack['selected']['sha256'] and digest(installed)==pack['selected']['installed'],
         'Wrong package or installed module')
    pre=LOAD(HERE.parent/'2026-12-03-tx6-pci-dma/EVIDENCE.json')
    old_runs=LOAD(OLD/'EVIDENCE.json')
    parent_run=ROOT/'.local/maintenance-disk-20261203/radio-response-runs/v3-patch-ok'
    need(runtime_binding(parent_run)==old_runs['reviewed_runtime'],'Wrong reviewed predecessor harness')
    prefix=OLD.relative_to(ROOT).as_posix()+'/'
    expected_inputs={k:v for k,v in LOAD(parent_run/'inputs.json').items()
                     if not k.startswith(prefix) or k[len(prefix):] in REPLAY}
    for f in (HERE/'launch.py',HERE/'replay.py',HERE/'retire_witness.py',OLD/'wm_input.py',OLD/'crosscheck.py',lock):
        expected_inputs[f.relative_to(ROOT).as_posix()]=digest(f)
    rom=old_runs['runs']['patch-release']['transfer']
    wm=(old.M/'firmware/mt7996/mt7996_wm.bin').read_bytes()
    need(sha256(wm).hexdigest()==WM,'Wrong selected WM input')
    table=len(wm)-36-40*wm[-34];target,size=struct.unpack_from('<II',wm,table+16)
    flags=wm[table+24];mode=(1<<31)|(flags&6)|(9 if flags&1 else 0)|(64 if flags&16 else 0)
    rows={};bindings=None
    for profile,label,limits in [('split',split,[0,4,4,10]),('stationary',stationary,[0,0])]:
        need(label.isascii() and label.replace('-','').isalnum() and len(label)<=25,'Bad run label')
        out=AREA/label;m=LOAD(out/'inputs.json')
        need(m==expected_inputs,'Incomplete or unrelated replay input set')
        for name,pin in m.items():
            p=Path(name)
            need(not p.is_absolute() and '..' not in p.parts and p.parts[0] in ('firmware','tools','tests','research')
                 and len(pin)==64 and all(c in '0123456789abcdef' for c in pin) and digest(out/'inputs'/pin)==pin
                 and digest(ROOT/p)==pin,'Frozen harness or input differs')
        current=digest(out/'inputs.json')
        if bindings is None:bindings=current
        need(current==bindings,'Different frozen sources across runs')
        rf=out/'proof/result.json';d=LOAD(rf);r=d['response'];wire=out/'proof/wire.json'
        need(d['mode']=='native-reset' and d['source_lock']==LOCK and d['modules']=={**pre['module_pins'],'mt76.ko':CORE}
             and d['wire_count']==23 and digest(wire)==WIRE and len(LOAD(wire))==23 and d['radio_mcu']==pre['radio_mcu']
             and (d['loader'],d['manifest'])==(pre['loader'],pre['manifest']) and d['parked']==[1]*8
             and d['masks']==[255]*3 and d['drain_state']==[0]*13 and d['verified']['bidirectional_checks'] is True
             and d['verified']['posted_pages']==7670 and d['hardware'] is False and d['physical_irqs'] is False,
             'Not the startup, modules or firmware reset selected for this run')
        check=verify(r['posted'],r['epochs'],ring_size=128)
        need(r['release']==check and r['profile']==profile and r['patch_boundary']=='wm-file-request'
             and [e['consumer'] for e in r['epochs']]==limits and r['device_cursor_origin']=='modeled'
             and r['cleanup_scheduled'] is True and r['nested_bh_returns']>0
             and r['live_kernel_skbs']==r['live_streaming_leases']==check['retained']
             and not any(r[k] for k in ('hardware','physical_quiescence','streaming_backing_reused','wm_payload_published')),
             'Wrong lifetime or observation scope')
        need([p['sha256'] for p in r['posted']]==rom['chunk_hashes'] and [p['length'] for p in r['posted']]==rom['chunk_lengths']
             and r['source_file']=='mediatek/mt7996/mt7996_wm.bin' and r['file_hash']==WM and r['file_check']==0
             and r['first_region']==dict(target=target,length=size,mode=mode) and r['wm_command']['cmd']==1
             and (r['wm_command']['seq'],r['wm_command']['bytes'],r['wm_command']['producer'])==(15,76,5),
             'Wrong published patch, served WM bytes or native region request')
        rows[profile]=dict(label=label,result_sha256=digest(rf),wire_sha256=WIRE,source_manifest=current,**r)
    need(rows['split']['posted']==rows['stationary']['posted'] and rows['split']['wm_command']==rows['stationary']['wm_command']
         and rows['split']['result_sha256']!=rows['stationary']['result_sha256'],'Not matched independent controls')
    return dict(source_lock=LOCK,firmware_pair=LOAD(lock)['checked_npu_pair'],build=build,package=pack,runs=rows,
                portable_guard_cases=window_check(True),layout=layout(),worker=review(),
                physical_completion=False,full_fit=False,radio_boot=False)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('output',type=Path);p.add_argument('--split',default='split-a')
    p.add_argument('--stationary',default='stationary-a');args=p.parse_args()
    doc=qualify(args.split,args.stationary)
    with args.output.open('x') as f:json.dump(doc,f,indent=2);f.write('\n')
