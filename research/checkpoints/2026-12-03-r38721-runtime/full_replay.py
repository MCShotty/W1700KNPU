"""Execute two complete reset generations and held CLOSE on the r38721 packaged firmware, then reread every RPC."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

import guest
from guest import AREA, BOARD, BWRAP, CALLER, HOST, LOCK, PAIR_PIN, PARENT, PUBLIC, PUBLISHED, SAFE, SRC, cap
from guest import digest, known, need, predecessor_inputs, publication, room, save
from caller import SCRATCH
from reference import apk, ref
from source_cache import floors
from world_build import stop_owned
import full_caller_replay as positive
import full_profile as old_full
import verify_full as independent

HERE=Path(__file__).resolve().parent
REF='e15f95e7dbc6a56a7b94f68024fa9315d448ac92aaf49db2e3cfffc1ae1915ac'
VERIFIER='e33d3d88b4af3f7e24a7309ec689c9f58482cc28501a03b8aec4ca97bbcfd281'
OLD_MATRIX='2fb3652d2f013190ab7128db99c09b0089bd7193a966b938585d9e1e52ffa45d'
OLD_LOCK='82d3f92908d43e7b50340d561bcb89c359950e3ac0c7e35d3ff9574f6d42ef35'
CONTROL=('publication.py','caller.py','guest.py','reference.py','readback.py','full_replay.py')
HISTORICAL=('2026-12-02-upstream-band-bypass','2026-12-02-current-module-link','2026-12-02-npu-module-build',
            '2026-12-02-upstream-refresh','2026-12-03-selected-world')
PROFILE_TAGS=('v3','v31','wed')


def bindings():
    pub,loader=publication();base=AREA/'reference-a'
    reference=json.loads(known(base/'reference.json',REF).read_bytes());firmware=reference['firmware']
    archive=known(base/firmware['archive'],firmware['sha256'])
    need(archive.is_relative_to(base/'archive/out') and reference['source_lock_sha256']==LOCK and reference['publication_sha256']==PUBLISHED
         and reference['pair_sha256']==PAIR_PIN and reference['caller_sha256']==CALLER and reference['raw_firmware_executed'] is False and
         reference['world_modules_bound'] is False and reference['positive_total']==19261 and firmware['missing_data_rejected'] and
         firmware['files']['en7581_MT7996_npu_rv32.bin']==loader['publication_output']['CODE-copied.bin'] and
         [r['required_total'] for r in reference['profiles']]==[6421,6421,6419],'Wrong packaged-firmware/host reference')
    known(Path(independent.__file__).resolve(),VERIFIER)
    return reference,archive


def source_pins():
    return old_full.helper_pins()|{str((HERE/n).relative_to(HOST)):digest(HERE/n) for n in CONTROL}|{
        str(Path(independent.__file__).resolve().relative_to(HOST)):VERIFIER}


def execute_profile(dest,p,refdoc):
    dest.mkdir();state,raw,geom=guest.boot(p);target=refdoc['profiles'][p]
    classic,exe=ref.build(dest);need(digest(exe)==refdoc['host_oracle_sha256'],'Different compiled reference')
    tmp=dest/'host-reference';tmp.mkdir();host,seq=ref.advance_to_activation(tmp,classic,exe,raw,state.plan,geom);okay=False
    try:
        spans=geom['rro_enrollment']['extents']
        active=guest.caller_peer.drive(state,dest,raw,spans,host.layout,'activation')
        save(dest/'activation.json',active)
        tail=positive.tail(state,active,raw,spans,host,seq,target,dest);okay=True
    finally:host.close(okay)
    save(dest/'result.json',dict(format='w1700k-r38721-packaged-positive-v1',**state.proof,reference_sha256=REF,
         firmware_apk_sha256=refdoc['firmware']['sha256'],initialization=active,tail=tail,positive_requests=target['required_total'],
         modeled_mcu_completions=2050,full_positive_profile=True,world_modules_bound=False))


def verify_profile(folder,p,refdoc,pin,legacy):
    src=AREA/'current-callers-a';call=json.loads(known(src/'result.json',CALLER).read_bytes())['profiles'][p]
    raw=known(src/f'caller-{p}.bin',call['trace_sha256']).read_bytes();plan=next(cap.old.frames(raw))[3][32:248]
    doc=json.loads(known(folder/'result.json',pin).read_bytes());_,geom,_=predecessor_inputs(p);target=refdoc['profiles'][p]
    if legacy:
        matrix=json.loads(known(SRC/'research/checkpoints/2026-12-03-current-producer/RAW-MATRIX.json',OLD_MATRIX).read_bytes())
        need(doc['source_lock_sha256']==matrix['source_lock_sha256']==OLD_LOCK and matrix['profiles'][p]['marker_sha256']==pin and
             doc['producer_sha256']==matrix['producer_sha256'],'Wrong legacy control')
    else:
        need(doc['format']=='w1700k-r38721-packaged-positive-v1' and doc['source_lock_sha256']==LOCK and doc['pair_sha256']==PAIR_PIN
             and doc['publication_sha256']==PUBLISHED and doc['caller_sha256']==CALLER and doc['reference_sha256']==REF and
             doc['firmware_apk_sha256']==refdoc['firmware']['sha256'] and doc['model_dtb_sha256']==BOARD and
             doc['world_modules_bound'] is False,'Cannot credit an older run to r38721')
    need(doc['profile']==p and doc['harts_parked']==8 and doc['raw_reset'] is True and not doc['synthetic_postload_plan_writes']
         and doc['full_positive_profile'] is True and doc['modeled_mcu_completions']==2050 and not doc['hardware'],'Wrong positive-profile scope')
    a,mem,mb,_,_=independent.activation(folder,plan,raw,geom,target['activation_sequence'],True)
    need(independent.equal(a,doc['initialization']) and independent.equal(a,json.loads((folder/'activation.json').read_bytes())),
         'Initialization does not independently reconstruct')
    t=independent.tail(folder,target,plan,raw,geom,mem,mb,target['terminal_sequence'],True)
    count=sum(a['operations'].values())+sum(t['counts'].values());pools=len(a['checks'])+len(t['complete_pool_checks'])
    need(independent.equal(t,doc['tail']) and count==target['required_total']==doc['positive_requests'] and pools==38,
         'Reset/CLOSE does not independently reconstruct')
    return dict(profile=p,source_lock_of_execution=doc['source_lock_sha256'],marker_sha256=pin,reference_sha256=REF,
                rpcs=count,whole_pool_checks=pools,terminal_sequence=target['terminal_sequence'],held_close=True,
                modeled_mcu_completions=2050,legacy_artifact=legacy,new_execution_verified=not legacy,physical_retirement=False)


def inside(name,p,action,identity,pin):
    out=AREA/name;st=out.stat()
    need(identity==f'{st.st_dev}:{st.st_ino}' and bool(os.statvfs('/').f_flag&os.ST_RDONLY) and
         os.environ.get('NPU_EMULATION_TIMEOUT_US')=='10000000','Missing dedicated replay namespace')
    inputs=json.loads(known(out/'inputs.json',pin).read_bytes());need(inputs['helpers']==source_pins() and
        inputs['source_lock_sha256']==LOCK and inputs['reference_sha256']==REF,'Frozen original inputs changed')
    refdoc,_=bindings();folder=out/f'profile-{p}'
    if action=='raw':execute_profile(folder,p,refdoc)
    else:
        legacy=action=='previous'
        if legacy:
            folder=SCRATCH/f'ff3d-full-{PROFILE_TAGS[p]}-a'
            matrix=json.loads(known(SRC/'research/checkpoints/2026-12-03-current-producer/RAW-MATRIX.json',OLD_MATRIX).read_bytes())
            marker=matrix['profiles'][p]['marker_sha256']
        else:marker=json.loads((out/f'terminal-{p}.json').read_bytes())['sha256']
        save(out/f'verified-{p}.json',verify_profile(folder,p,refdoc,marker,legacy))


def child(cmd,env,out,p,action):
    with (out/f'{p}-{action}.log').open('xb') as log:
        proc=subprocess.Popen(cmd,env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
        start=time.monotonic()
        try:
            while True:
                try:rc=proc.wait(timeout=110);break
                except subprocess.TimeoutExpired:pass
                floors(100<<20)
                need(time.monotonic()-start<(14400 if action=='raw' else 1200),'Replay phase exceeded its wall budget')
            need(rc==0,f'{action} profile {p} exited {rc}; see {log.name}')
        finally:stop_owned(proc)


def run(name,legacy,wait):
    need(SAFE.fullmatch(name),'Invalid run');budget=room(wait,caps=((256 if legacy else 384)<<20,))
    out=AREA/name;out.mkdir(mode=0o700);save(out/'admission.json',budget);refdoc,archive=bindings()
    lock=os.open(AREA/'full-r38721.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        frozen=out/'control';frozen.mkdir(mode=0o700);sp=source_pins()
        for n in CONTROL:shutil.copyfile(known(HERE/n,sp[str((HERE/n).relative_to(HOST))]),frozen/n)
        with TemporaryDirectory(dir=out) as t:
            wd=Path(t);tree=SRC/'.build/openwrt-ubi2-20261203-e5a5'
            _,files=apk.verify_firmware_archive(tree,wd,archive,refdoc['firmware']['files'],wd/'files')
            need(files==refdoc['firmware']['files'],'Archive does not contain this replay pair')
        (out/'verifier-temp').mkdir(mode=0o700)
        save(out/'inputs.json',dict(format='w1700k-r38721-full-replay-inputs-v1',source_lock_sha256=LOCK,reference_sha256=REF,
             caller_sha256=CALLER,publication_sha256=PUBLISHED,firmware_apk_sha256=digest(archive),helpers=sp,
             legacy_comparison=legacy,world_modules_bound=False,hardware=False,invocation=os.environ['INVOCATION_ID']))
        ip=digest(out/'inputs.json');print('Admitted',('older transcript control' if legacy else 'new serial raw replay'),ip,flush=True)
        pair=AREA/'current-pair-a';box=[known(HOST/'.local/npu-bwrap-xino-20261021/bin/bwrap',BWRAP),'--unshare-all','--die-with-parent',
             '--ro-bind','/','/','--proc','/proc','--dev','/dev','--tmpfs','/tmp','--ro-bind',pair/'logical',PARENT,
             '--ro-bind',pair/'originals',PARENT/PUBLIC,'--bind',out,out]
        for n in ('tools','tests','firmware'):box+=['--ro-bind',SRC/n,HOST/n]
        for n in HISTORICAL:box+=['--ro-bind',SRC/'research/checkpoints'/n,HOST/'research/checkpoints'/n]
        box+=['--ro-bind',frozen,HERE,'--chdir',HOST];st=out.stat();identity=f'{st.st_dev}:{st.st_ino}'
        env=dict(PATH='/usr/local/bin:/usr/bin:/bin',HOME='/tmp',LC_ALL='C',PYTHONDONTWRITEBYTECODE='1',NPU_EMULATION_TIMEOUT_US='10000000',
              PYTHONPATH=os.pathsep.join(str(HOST/x) for x in ('tools','tests','tests/npu','.local/npu-reset/python-lib')))
        rows=[]
        for p in range(3):
            for action in (('previous',) if legacy else ('raw','verify')):
                cmd=list(box)
                if action!='raw':cmd+=['--bind',out/'verifier-temp',SCRATCH/'rebase-ff3d-20261202']
                cmd+=['/usr/bin/python3','-B',HERE/'full_replay.py',name,'--inside',identity,'--action',action,'--profile',str(p),'--inputs-pin',ip]
                child(cmd,env,out,p,action)
                if action=='raw':save(out/f'terminal-{p}.json',dict(sha256=digest(out/f'profile-{p}/result.json')))
            row=json.loads((out/f'verified-{p}.json').read_bytes());need(row['profile']==p and row['legacy_artifact']==legacy,'Wrong reconstruction')
            rows.append(row);print('Verified profile',p,row['rpcs'],flush=True)
        total=sum(r['rpcs'] for r in rows);checks=sum(r['whole_pool_checks'] for r in rows)
        need(total==19261 and checks==114 and digest(out/'inputs.json')==ip,'Incomplete full matrix')
        save(out/'result.json',dict(inputs_sha256=ip,compared_caller_source_lock=LOCK,profiles=rows,rpcs=total,whole_pool_checks=checks,
             fresh_r38721_raw_matrix=not legacy,legacy_comparison_only=legacy,firmware_apk_sha256=digest(archive),
             world_modules_bound=False,physical_retirement=False,hardware=False))
        print('Terminal matrix',digest(out/'result.json'),flush=True)
    except BaseException as exc:
        save(out/'failure.json',dict(error=repr(exc),passed=False));raise
    finally:os.close(lock)


if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('name');a.add_argument('--compare-previous',action='store_true')
    a.add_argument('--wait-admission',type=int,default=0);a.add_argument('--inside');a.add_argument('--inputs-pin')
    a.add_argument('--action',choices=('raw','verify','previous'));a.add_argument('--profile',type=int,choices=range(3))
    args=a.parse_args();need(SAFE.fullmatch(args.name) and 0<=args.wait_admission<=900,'Invalid run or wait')
    if args.inside:inside(args.name,args.profile,args.action,args.inside,args.inputs_pin)
    else:run(args.name,args.compare_previous,args.wait_admission)
