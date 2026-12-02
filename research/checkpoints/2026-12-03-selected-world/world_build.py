"""Run the full selected OpenWrt world offline with native source, storage limits, and an independent FIT check."""
import argparse
from contextlib import ExitStack
import hashlib
import inspect
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

from source_cache import ROSTER, catalog, floors
from world_inputs import AREA, CONFIG, HOST, LOCK, ROOT, SAFE, digest, known, need, save, sources
from world_tree import PROJECT, env, runtime_probe, selected, sysbox
sys.path.insert(0,str(HOST/'tools'))
import npu_successor_replay as replay
from npu_world_stream_host import capture, inventory
from world_fit import inspect as inspect_fit

CACHE='c466a81dac42c7198cccd97f12f4ff3ec7c1b6595dfceaf4b7f2b6edf6bf2629'
PAIR='1a72ecda790684e726c7671a8a9ad447c6779d041a62a724a09d484a559670f4'
CAP=1536<<20
BUDGET=36<<30
DURATION=36*3600


def current_inputs(run,prepared):
    _,box=sources();lock,dirname,dest=selected()
    initial=json.loads(known(run/'prepared.json',prepared).read_bytes());tree=run/'build'/dirname
    need(initial['source_lock_sha256']==LOCK and initial['board_config_sha256']==CONFIG and not initial['old_target_outputs']
         and not initial['world'] and not initial['hardware'],'Wrong clean tree')
    for r,pin in [(tree,lock['openwrt']['base']),*((tree/'feeds'/n,v['commit']) for n,v in lock['feeds'].items())]:
        need(subprocess.check_output(['git','--no-optional-locks','-C',r,'rev-parse','HEAD'],text=True).strip()==pin,'Prepared Git drift')
    known(tree/'.config',CONFIG)
    cache=AREA/'public-cache-a';report=json.loads(known(cache/'result.json',CACHE).read_bytes())
    roster=json.loads(known(AREA/'roster-a/roster.json',ROSTER).read_bytes());expected=catalog(roster);dl=cache/'archives'
    need(report['complete'] is True and report['source_lock_sha256']==LOCK and report['roster_sha256']==ROSTER and
         {k:r['sha256'] for k,r in report['archives'].items()}==expected and {f.name for f in dl.iterdir()}==expected.keys(),
         'Source cache differs')
    for name,pin in expected.items():known(dl/name,pin)
    pair=AREA/'current-pair-a';pd=json.loads(known(pair/'result.json',PAIR).read_bytes())
    stage=pair/'logical/deploy/bin/fresh/package'
    need(pd['source_lock_sha256']==LOCK and pd['compiled_components']==21 and pd['private_compile'] and
         {f.name for f in stage.iterdir()}==set(pd['staged']),'Staged NPU firmware differs')
    for n,pin in pd['staged'].items():known(stage/n,pin)
    return box,tree,dest,dl,stage,pd['staged']


def admission():
    cg=Path('/sys/fs/cgroup')/Path(Path('/proc/self/cgroup').read_text().strip().split('::',1)[1]).relative_to('/')
    need(int((cg/'memory.max').read_text())==CAP and (cg/'memory.swap.max').read_text().strip()=='0' and
         os.getpriority(os.PRIO_PROCESS,0)>=19,'Wrong compiler limits')
    budget=floors(BUDGET)
    windows=int(replay.command(['powershell.exe','-NoProfile','-NonInteractive','-Command',
                '[Math]::Min([long](Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory * 1024,'
                ' [long](Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory).AvailableBytes)']))
    guest=int(next(x.split()[1] for x in Path('/proc/meminfo').read_text().splitlines() if x.startswith('MemAvailable:')))*1024
    need(min(windows,guest)>CAP+(2<<30),'Insufficient Windows/guest RAM after reservation')
    return budget|dict(memory_max=CAP,swap_max=0,jobs=1,windows_available=windows,guest_available=guest,
                       guest_disk_free=shutil.disk_usage(AREA).free,output_budget=BUDGET)


def disk_ok(first,now,guest):
    return (min(guest,now['scratch_free'])>(16<<30) and now['source_free']>(12<<30)+(128<<20) and
            max(first['scratch_free']-now['scratch_free'],first['guest_disk_free']-guest)<=BUDGET)


def stop_owned(proc):
    if proc.poll() is not None:return
    need(os.getpgid(proc.pid)==proc.pid,'Lost private child process group')
    os.killpg(proc.pid,signal.SIGTERM)
    try:proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        if proc.poll() is None and os.getpgid(proc.pid)==proc.pid:os.killpg(proc.pid,signal.SIGKILL)
        proc.wait(timeout=10)


def monitored(cmd,environment,dispatch,phase,budget,deadline):
    with (dispatch/(phase+'.log')).open('xb') as log:
        proc=subprocess.Popen(cmd,env=environment,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
        try:
            while True:
                try:code=proc.wait(timeout=25);break
                except subprocess.TimeoutExpired:pass
                snap=floors(0);guest=shutil.disk_usage(AREA).free
                need(time.monotonic()<deadline,'World deadline reached')
                need(disk_ok(budget,snap,guest),'World would exceed the backing-volume budget')
                with (dispatch/'resources.jsonl').open('a') as f:
                    f.write(json.dumps(dict(phase=phase,unix_ns=time.time_ns(),pid=proc.pid,scratch_guest=guest,**snap))+'\n')
            need(code==0,f'{phase} exited {code}; see {phase}.log')
        finally:stop_owned(proc)


def mounts(run,product,box,dest,dl,stage,*,lower=None):
    for n in ('upper','work','artifacts','objects','compiler-tmp'): (product/n).mkdir(mode=0o700)
    (product/'artifacts/npu-checked').mkdir(mode=0o700)
    base=sysbox(box,run,overlay=(product/'upper',product/'work'),lower=lower)
    base+=['--bind',product/'compiler-tmp','/tmp','--bind',product/'artifacts',dest/'bin','--bind',product/'objects',dest/'build_dir',
           '--ro-bind',dl,dest/'dl','--ro-bind',stage,dest/'bin/npu-checked']
    return base


def bootstrap_only(stage):
    dirs={'lib','stamp','usr','usr/include','usr/lib'}
    tc,=stage.glob('toolchain-*')
    if tc.name!='toolchain-aarch64_cortex-a53_gcc-14.4.0_musl' or tc.is_symlink():raise ValueError('Wrong toolchain stub')
    rows={f.relative_to(tc).as_posix():f for f in tc.rglob('*')}
    if (set(rows)!=dirs|{'info.mk','lib32','lib64'} or not all(rows[k].is_dir() and not rows[k].is_symlink() for k in dirs) or
        not all(rows[k].is_symlink() and os.readlink(rows[k])=='lib' for k in ('lib32','lib64')) or rows['info.mk'].is_symlink() or
        hashlib.sha256(rows['info.mk'].read_bytes()).hexdigest()!='54d5007b850a0dab3722b7d238269d14e6a1efeb15351eab16e382d092359282'):
        raise ValueError('Found a compiler, library, or changed metadata in the pristine toolchain stub')


def preflight(base,settings,dest):
    probe=runtime_probe(base,settings)
    checks="import hashlib,os,sys; from pathlib import Path\n"+inspect.getsource(bootstrap_only)+"""
p=Path(sys.argv[1]); assert all(os.statvfs(p/r).f_flag&os.ST_RDONLY for r in ('dl','bin/npu-checked')); assert not any((p/'build_dir').iterdir())
assert not any((p/'bin').glob('targets/*')); bootstrap_only(p/'staging_dir'); assert not Path('/sources').exists()
assert not any((p/'dl').glob('*.part')); print('isolated')"""
    need(subprocess.check_output(base+['/usr/bin/python3','-B','-c',checks,dest],env=settings,text=True).strip()=='isolated',
         'Stale staging or writable authority')
    return probe


def smoke(name,prepared,tag):
    need(SAFE.fullmatch(name) and SAFE.fullmatch(tag),'Invalid probe path')
    run=AREA/name;product=AREA/tag;product.mkdir(mode=0o700);box,tree,dest,dl,stage,pair=current_inputs(run,prepared)
    base=mounts(run,product,box,dest,dl,stage);(product/'home').mkdir();base+=['--bind',product/'home','/home/build']
    settings=env();probe=preflight(base,settings,dest)
    marker='.w1700k-overlay-probe';need(not (tree/marker).exists(),'Probe would shadow an existing source')
    code='from pathlib import Path; import sys; f=Path(sys.argv[1]); f.open("x").close()'
    subprocess.run(base+['/usr/bin/python3','-B','-c',code,dest/marker],env=settings,check=True)
    need((product/'upper'/tree.name/marker).is_file() and not (tree/marker).exists(),'Overlay wrote to its lower')
    with (product/'core.log').open('xb') as log:
        subprocess.run(base+['/usr/bin/make','-j1','-C',PROJECT/'firmware/npu','OUT='+str(dest/'bin/npu')],env=settings,check=True,
                       stdout=log,stderr=subprocess.STDOUT,timeout=160)
    from verify_merged_image import verify_core_objects
    core=product/'artifacts/npu';verified=verify_core_objects(core)
    save(product/'probe.json',dict(source_lock_sha256=LOCK,prepared_sha256=prepared,namespace=probe,overlay_copyup_verified=True,
         core=verified,archive_sha256=digest(core/'libw1700k-npu.a'),firmware_files=pair,world=False,hardware=False))


def execute(name,prepared):
    need(SAFE.fullmatch(name),'Unsafe world name');run=AREA/name
    need(run.resolve(strict=True)==run,'World path is not direct')
    with ExitStack() as locks:
        replay.acquire_writers(locks)
        budget=admission();box,tree,dest,dl,stage,firmware=current_inputs(run,prepared)
        dispatch=run/'dispatch-a';dispatch.mkdir(mode=0o700)
        phase='freeze';started=time.monotonic()
        try:
            base=mounts(run,run,box,dest,dl,stage)
            settings=env()|dict(GIT_ALLOW_PROTOCOL='file',CCACHE_MAXSIZE='2G',CARGO_BUILD_JOBS='1',GOMAXPROCS='1')
            probe=preflight(base,settings,dest)
            lower=capture(run/'build',dispatch/'lower.jsonl')
            helpers={f:digest(ROOT/'research/checkpoints/2026-12-03-selected-world'/f) for f in
                     ('world_build.py','world_tree.py','world_inputs.py','source_cache.py','world_fit.py')}
            invocation=os.environ['INVOCATION_ID']
            core=['/usr/bin/make','-j1','-C',PROJECT/'firmware/npu','OUT='+str(dest/'bin/npu')]
            make=['/usr/bin/make','-j1','-C',dest,'PKG_JOBS=-j1','V=s']
            save(dispatch/'launch.json',dict(source_lock_sha256=LOCK,prepared_sha256=prepared,cache_sha256=CACHE,
                 pair_sha256=PAIR,lower=lower,resources=budget,isolation=probe,helpers=helpers,invocation=invocation,
                 targets=['core','download','world'],inherited_toolchain=False,inherited_target_outputs=False,hardware=False))
            print('World admitted:',digest(dispatch/'launch.json'),flush=True)
            for phase,cmd in [('core',core),('download',make+['download']),('world',make+['world'])]:
                monitored(base+cmd,settings,dispatch,phase,budget,started+DURATION)
                if phase=='core':
                    from verify_merged_image import verify_core_objects
                    compiled=run/'artifacts/npu';members=verify_core_objects(compiled)
                    need(len(members)==26 and digest(compiled/'libw1700k-npu.a')==
                         '1cf89834941b57d1e8725b94924762c77c2a8ffc49394f6d0de730c6bd58304d','Actual RV32 world core differs from preflight')
                    save(dispatch/'core.json',dict(source_lock_sha256=LOCK,members=members,world=False))
                print('Completed',phase,flush=True)
            phase='source-readback'
            need(inventory(run/'build')==lower and current_inputs(run,prepared)[-1]==firmware and
                 all(digest(ROOT/'research/checkpoints/2026-12-03-selected-world'/f)==pin for f,pin in helpers.items()),
                 'Frozen source or producer changed')
            phase='fit-readback'
            observed=inspect_fit(run,firmware)
            save(dispatch/'world.json',dict(format='w1700k-offline-world-v1',source_lock_sha256=LOCK,
                 launch_sha256=digest(dispatch/'launch.json'),built_world=True,selected_fit=observed,hardware=False,raw_matrix_bound=False))
            print('Verified world FIT:',digest(dispatch/'world.json'),flush=True)
        except BaseException as exc:
            save(dispatch/'failure.json',dict(phase=phase,passed=False,error=repr(exc),hardware=False))
            raise


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('name');cli.add_argument('prepared_sha256')
    cli.add_argument('--probe',metavar='FRESH_PROBE_DIRECTORY')
    args=cli.parse_args()
    if args.probe:smoke(args.name,args.prepared_sha256,args.probe)
    else:execute(args.name,args.prepared_sha256)
