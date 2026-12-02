"""Keep the selected worktree separate from host storage, toolchain and replay resources."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
GIT = Path(subprocess.check_output(['git','-C',ROOT,'rev-parse','--path-format=absolute','--git-common-dir'],
                                  text=True).strip()).resolve(strict=True)
HOST = GIT.parent
if GIT.name != '.git' or not GIT.is_dir():
    raise ValueError('Expected a local non-bare project and its shared storage root')

# Storage guards operate on the registered Ubuntu root and its C-backed scratch mount.
sys.path.insert(0,str(HOST/'tools'))
import link_npu_successor as link
import npu_successor_replay as replay
import npu_storage_budget as storage
from npu_replay_proof import digest, path_under, read_pinned, require
from npu_world_stream_host import capture, inventory, save
sys.path.insert(0,str(HOST/'research/checkpoints/2026-12-02-npu-module-build'))
import wireless_build as wifi

SCRATCH=link.SCRATCH
LOCK=ROOT/'firmware/source-lock.json'
LOCK_PIN='bef7735e889e68d0da10e551ebd9cc58cdfabe02644bf615c3d65617591e1f71'
AUDIT=HERE.parent/'2026-12-03-upstream-mdio/EVIDENCE.json'
AUDIT_PIN='8fbdf6901b5dee2c97acab2edaae5d1ee521775e69f844d15966d273fb12fb7e'
TC_REL='.build/merged-openwrt/staging_dir/toolchain-aarch64_cortex-a53_gcc-14.4.0_musl'
TC_ID=dict(format='w1700k-tree-jsonl-v1',entries=3347,sha256='5c38f85132f9ff3f8e63e7df06927d7b1002b8f8000d0cbbe713ba2d5f781a4d')
NAMES=dict(kernel='linux-6.18.64',backports='mac80211-regular/backports-7.2',mt76='mt76-2026.10.28~0936617d')


def directory(base,child):
    return path_under(base,child,directory=True)


def support(names=None):
    roots=[HOST/'tools',HOST/'tests/npu',HOST/'research/checkpoints']
    pins={}
    files=[Path(n).resolve() for m in list(sys.modules.values()) if (n:=getattr(m,'__file__',None))] if names is None else [
        path_under(HOST,n) for n in names]
    for f in files:
        if f.suffix!='.py' or not any(f.is_relative_to(base) for base in roots):
            require(names is None,'Unrecognized host helper')
            continue
        rel=f.relative_to(HOST);other=path_under(ROOT,rel)
        require(digest(f)==digest(other),'Host support and selected source differ: '+str(rel))
        pins[str(rel)]=digest(f)
    return pins


BASE_SUPPORT=tuple(support())


def sources():
    audit,_=read_pinned(AUDIT,AUDIT_PIN);lock,_=read_pinned(LOCK,LOCK_PIN)
    require(audit['source']['lock_sha256']==LOCK_PIN and link.ROOT==HOST and replay.ROOT==HOST,'Wrong authority')
    build=directory(ROOT,lock['build_directory'])
    for repo,pin in [(build,lock['openwrt']['base']),*((build/'feeds'/n,v['commit']) for n,v in lock['feeds'].items())]:
        require(subprocess.check_output(['git','-C',repo,'rev-parse','HEAD'],text=True).strip()==pin,'Wrong Git input')
    require(digest(build/'.config')==digest(ROOT/'firmware/build.config')==audit['source']['config_sha256'],'Board config changed')
    stage=directory(SCRATCH,'dec03-2cca-audit')
    trees={k:directory(stage,'native/linux-airoha_an7581/'+v) for k,v in NAMES.items()}
    trees['toolchain']=directory(HOST,TC_REL)
    seed=path_under(stage,'config-seed')
    cfg=path_under(stage,'kernel-config/.config')
    require(digest(seed)==audit['prepared_native']['config_seed_sha256'] and
            digest(cfg)==audit['prepared_native']['kernel_config_sha256'],'Kernel configuration drift')
    for name,row in link.sources.component_paths(lock).items():
        require(digest(path_under(trees['kernel'],name))==row['sha256'],'Prepared driver component drift: '+name)
    expected={k:v['after'] for k,v in audit['prepared_native']['trees'].items()}|{'toolchain':TC_ID}
    return lock,build,seed,cfg,trees,expected


def growth(limit,resident_anon):
    require(type(limit) is int and limit>0 and type(resident_anon) is int and 0<=resident_anon<=limit,
            'Invalid cgroup anonymous footprint')
    return limit-resident_anon


def cgroup_growth(group,limit):
    require(group.is_absolute() and group!=Path('/'),'Expected a dedicated cgroup')
    cg=Path('/sys/fs/cgroup')/group.relative_to('/')
    cap=int((cg/'memory.max').read_text())
    require(cap==limit and (cg/'memory.swap.max').read_text().strip()=='0','Unexpected cgroup limits')
    fields=dict(line.split() for line in (cg/'memory.stat').read_text().splitlines())
    # MemAvailable may include the page cache. Credit only resident anonymous pages in swap-disabled groups.
    return growth(cap,int(fields['anon']))


def current_cap():
    group=Path(Path('/proc/self/cgroup').read_text().strip().split('::',1)[1])
    require(group.is_absolute() and group!=Path('/'),'Expected a dedicated worker cgroup')
    limit=int((Path('/sys/fs/cgroup')/group.relative_to('/')/'memory.max').read_text())
    require(limit in (1408<<20,link.CAP) and os.getpriority(os.PRIO_PROCESS,0)>=19,'Unknown worker cap or priority')
    return limit


def concurrent_headroom(cap):
    here=Path(Path('/proc/self/cgroup').read_text().strip().split('::',1)[1])
    reserved={'current-worker':cgroup_growth(here,cap)}
    for tag in ('v3','v31','wed'):
        unit=f'w1700k-ff3d-full-{tag}-a.service'
        state=subprocess.check_output(['systemctl','--user','show',unit,'-p','ActiveState','-p','ControlGroup'],text=True)
        fields=dict(line.split('=',1) for line in state.splitlines())
        if fields['ActiveState'] in ('inactive','failed'):continue
        group=Path(fields['ControlGroup'])
        require(fields['ActiveState'] in ('active','activating','deactivating') and group.name==unit and group!=here,
                'Cannot account for the live replay')
        reserved[unit]=cgroup_growth(group,1<<30)
    return reserved


def admission(output):
    cap=current_cap()
    mount=replay.scratch_mount()
    require(directory(HOST/'.local',SCRATCH)==SCRATCH and SCRATCH.stat().st_dev!=HOST.stat().st_dev,'Unexpected storage root')
    def disks():
        system=storage.observe(HOST);scratch=storage.windows_query('W1700K-BuildScratch-20261021')
        require(system['host']['drive']=='D' and system['host']['vhd_path']==r'D:\WSL\Ubuntu\ext4.vhdx' and
                scratch['drive']=='C' and scratch['vhd_path']==
                r'C:\Users\captain\W1700K-BuildScratch\2026-10-21-native-wsl-v1\distro\ext4.vhdx','Backing volumes changed')
        free=shutil.disk_usage(SCRATCH)
        budget=dict(snapshot=0,cache=0,overlay=0,output=output,margin=12<<30)
        out=storage.evaluate(dict(host=scratch,guest=dict(free_bytes=free.free,total_bytes=free.total)),budget)
        primary=storage.evaluate(system,budget|{'output':128<<20})
        require(out['passed'] and primary['passed'],'Insufficient backing-volume reserve')
        return {'scratch_output':out,'source_storage':primary}
    record=dict(mount=mount,jobs=1,memory_max=cap,swap_max=0,hardware=False,**disks())
    start=time.monotonic()
    while True:
        reserved=concurrent_headroom(cap)
        windows=int(link.command(['powershell.exe','-NoProfile','-NonInteractive','-Command',
            '[Math]::Min([long](Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory * 1024,'
            ' [long](Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory).AvailableBytes)']))
        available=int(next(s.split()[1] for s in Path('/proc/meminfo').read_text().splitlines()
                           if s.startswith('MemAvailable:')))*1024
        required=max(cap+link.RESERVE,link.RESERVE+sum(reserved.values()))
        if min(windows,available)>=required:break
        print(f'Waiting before compilation: guest={available} host={windows} required={required}',flush=True)
        require(time.monotonic()-start<900,'Aggregate memory reserve did not become available')
        time.sleep(20)
        record.update(disks())
    record.update(worker_growth_bytes=reserved,aggregate_required=required,guest_at_admission=available,windows_available=windows,
                  admission_wait_seconds=round(time.monotonic()-start,2))
    return record


def sandbox(work):
    return [str(path_under(HOST,link.BWRAP)),'--unshare-all','--die-with-parent','--ro-bind','/','/',
            '--bind',str(work),str(work),'--tmpfs','/tmp','--proc','/proc','--dev','/dev']
