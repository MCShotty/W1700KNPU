"""Build the tx1 world without using failed host objects, older target modules, or network access."""
import argparse
from contextlib import ExitStack
from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from collections.abc import Callable

from qualify import AREA, BASELINE, CK, HOST, LOCK, ROOT, SCRATCH, SOURCE, admit, digest, need, out
from source_cache import catalog, ROSTER
from world_build import CACHE, PAIR, BUDGET, CAP, DURATION, monitored, mounts, preflight
from world_tree import PROJECT, env
from world_inputs import known, save, BWRAP
from world_fit import inspect_selected
from npu_world_stream_host import capture, inventory
from npu_successor_replay import acquire_writers
from verify_merged_image import verify_core_objects

HERE = Path(__file__).resolve().parent
OLD = SCRATCH / 'dec03-e5a5-audit/selected-world'
CONFIG = 'a6207721059ea864fc7690d1cffb85be6e4ee3403e39482484a461406b4627c7'
NEW_PATCH = 'package/kernel/mt76/patches/902-w1700k-host-tx-publication.patch'
MODULE = 'afaabdcfc828feae163e17f20c3769257ae988fb0ced3f02778cb6567cff9022'


@dataclass(frozen=True)
class Selection:
    linked: str = 'dec03-e5a5-tx1'
    pin: str = LOCK
    config: str = CONFIG
    revision: str = 'r38721-merged-e5a5b349ed-tx1'
    output: Path = AREA
    evidence: Path = HERE/'EVIDENCE.json'
    module: str = MODULE
    previous: str = 'w1700k-e5a5-world-a.service'
    runner: Path = HERE/'world.py'
    extra_helpers: tuple = ()
    radio_check: Callable | None = None
    selected_firmware: Callable | None = None
    other_predecessors: tuple = ()
    image_check: Callable | None = None
    source_cache: Callable | None = None
    cache_check: Callable | None = None


def inputs(selection=Selection()):
    lock = json.loads(known(ROOT / 'firmware/source-lock.json', selection.pin).read_bytes())
    old = json.loads(known(SOURCE.parents[1] / 'firmware/source-lock.json', BASELINE).read_bytes())
    build = ROOT / lock['build_directory']
    version = (ROOT / 'firmware/overlay/openwrt/version').read_text().strip()
    need(ROOT == SCRATCH / selection.linked and build.resolve(strict=True) == build and
         version == selection.revision, 'Wrong linked source')
    known(build / '.config', selection.config)
    need((SOURCE / '.config').read_bytes().replace(b'r38721-merged-e5a5b349ed"',version.encode()+b'"')
         == (build / '.config').read_bytes(), 'Another package selection changed')
    # Only these two export entries and the project build/revision labels may differ.
    for key in set(old) | set(lock):
        if key=='checked_npu_pair' and selection.selected_firmware is not None and key not in old:
            continue
        if key not in ('build_directory','snapshot','openwrt'):
            need(old[key] == lock[key], 'Changed upstream, component or feed: '+key)
    def entries(doc):
        return {e['path']:e for e in doc['openwrt']['changed_files']}
    a,b = entries(old),entries(lock)
    need({k:v for k,v in old['openwrt'].items() if k!='changed_files'} ==
         {k:v for k,v in lock['openwrt'].items() if k!='changed_files'} and
         b.keys()-a.keys()=={NEW_PATCH} and not (a.keys()-b.keys()) and
         {k for k in a if a[k]!=b[k]}=={'version'}, 'Download or firmware input changed')
    for name, row in [('openwrt',lock['openwrt']),*lock['feeds'].items()]:
        repo = build if name == 'openwrt' else build / 'feeds' / name
        pin = row['base'] if name=='openwrt' else row['commit']
        need(out('git','--no-optional-locks','-C',repo,'rev-parse','HEAD') == pin, 'Unexpected Git ref: '+name)
    for label, src in [('openwrt',build),('luci',build/'feeds/luci')]:
        for r in lock[label]['changed_files']:
            path = known(src/r['path'],r['sha256'])
            need(path.stat().st_mode & 0o777 == int(r['mode'],8), 'Export file mode differs: '+r['path'])
    cache = OLD/'public-cache-a'
    result = json.loads(known(cache/'result.json',CACHE).read_bytes())
    expected = catalog(json.loads(known(OLD/'roster-a/roster.json',ROSTER).read_bytes()))
    dl = cache/'archives'
    need(result['complete'] and result['source_lock_sha256']==BASELINE and result['roster_sha256']==ROSTER and
         {n:r['sha256'] for n,r in result['archives'].items()} == expected and
         {p.name for p in dl.iterdir()} == expected.keys(), 'Invalid parent source cache')
    for n,pin in expected.items():
        known(dl/n,pin)
    if selection.source_cache:
        dl=selection.source_cache(build,dl,expected)
    if selection.selected_firmware:
        stage,files=selection.selected_firmware(lock)
        need(set(files)=={p.name for p in stage.iterdir()} and
             files.get('en7581_MT7996_npu_rv32.bin')==lock['checked_npu_pair']['code'] and
             files.get('en7581_MT7996_npu_data.bin')==lock['checked_npu_pair']['data'],
             'Selected firmware does not match the source lock')
        for n,pin in files.items():known(stage/n,pin)
        return lock,build,version,dl,stage,files
    pair = OLD/'current-pair-a'
    receipt = json.loads(known(pair/'result.json',PAIR).read_bytes())
    stage = pair/'logical/deploy/bin/fresh/package'
    ev = json.loads(selection.evidence.read_bytes())
    need(receipt['source_lock_sha256']==BASELINE and receipt['compiled_components']==21 and receipt['private_compile']
         and ev['source_lock_sha256']==selection.pin and ev['compiled_host']['module_sha256']==selection.module and
         set(receipt['staged']) == {p.name for p in stage.iterdir()}, 'Unbound staged pair')
    for n,pin in receipt['staged'].items():
        known(stage/n,pin)
    return lock,build,version,dl,stage,receipt['staged']


def check_make(base, local, dest):
    env_file = '/run/w1700k-serial-cmake.mk'
    probe = ('--eval=w1700k-jobs: ; @: $(info HOST-CMD|$(HOST_CONFIGURE_CMD))'
             '$(info HOST-NINJA|$(NINJA))$(info HOST-FIRST|$(firstword $(MAKEFILE_LIST)))')
    answers = {}
    for pkg, needed in [('cmake',True),('flex',False)]:
        args = ['/usr/bin/make','-r','-s','-j1','--no-print-directory','-C',dest/'tools'/pkg,'TOPDIR='+str(dest),
                probe,'w1700k-jobs']
        got = subprocess.check_output(base+args,env=local,text=True,stderr=subprocess.STDOUT)
        rows = dict(l.split('|',1) for l in got.splitlines() if l.startswith(('HOST-CMD|','HOST-NINJA|','HOST-FIRST|')))
        need(rows['HOST-CMD'].split() == ['bash','./configure']+(['--parallel=1'] if needed else [])
             and rows['HOST-NINJA'].split()[-1]=='-j1' and rows['HOST-FIRST']=='Makefile',
             'Resource override ineffective or hides the package makefile: '+pkg)
        answers[pkg] = rows
    missing = {k:v for k,v in local.items() if k!='MAKEFILES'}
    control = subprocess.check_output(base+['/usr/bin/make','-r','-s','-j1','--no-print-directory','-C',
           dest/'tools/cmake','TOPDIR='+str(dest),probe,'w1700k-jobs'],env=missing,text=True,stderr=subprocess.STDOUT)
    need('HOST-CMD|bash ./configure\n' in control and local['MAKEFILES']==env_file, 'Unbounded control not distinguished')
    # Use the real aggregate rule; firstword(MAKEFILE_LIST) must lead its recursive makes to the package.
    got = subprocess.check_output(base+['/usr/bin/make','-r','-j1','-C',dest,'V=s','prereq'],
                                  env=local,text=True,stderr=subprocess.STDOUT,timeout=300)
    need('Package prerequisite check failed' not in got,'Selected package prerequisites failed')
    answers['package_prereq']='passed'
    return answers


def check_predecessors(selection):
    for unit in (*selection.other_predecessors,selection.previous):
        state=out('systemctl','--user','show',unit,'-p','ActiveState','--value')
        need(state in ('failed','inactive'), 'Predecessor world still active: '+unit)
    if selection.pin==LOCK:
        need(state=='failed' and out('systemctl','--user','show',selection.previous,'-p','Result','--value')=='oom-kill',
             'Predecessor not terminal OOM')


def execute(probe=False, attempt='b', selection=Selection()):
    need(attempt in (tuple('abcdef') if probe else ('a','b')),'Unknown attempt')
    with ExitStack() as locks:
        if not probe:
            check_predecessors(selection)
            acquire_writers(locks)
        budget = admit(cap=(384<<20) if probe else CAP)
        budget = dict(budget['storage'], windows_available=budget['windows'],guest_available=budget['linux'],
                      required=budget['required'],pending=budget['pending'],jobs=1,
                      guest_disk_free=shutil.disk_usage(selection.output).free,output_budget=BUDGET)
        lock,tree,revision,dl,stage,pair = inputs(selection)
        known(HOST/'.local/npu-bwrap-xino-20261021/bin/bwrap',BWRAP)
        run = selection.output/(('world-probe-' if probe else 'world-')+attempt)
        run.mkdir(mode=0o700)
        dispatch = run/'dispatch'
        dispatch.mkdir()
        phase = 'preflight'
        try:
            (run/'home').mkdir()
            dest = PROJECT/lock['build_directory']
            base = mounts(run,run,HOST/'.local/npu-bwrap-xino-20261021/bin/bwrap',dest,dl,stage,lower=tree.parent)
            base += ['--ro-bind',HERE/'serial-cmake.mk','/run/w1700k-serial-cmake.mk']
            local = env() | dict(GIT_ALLOW_PROTOCOL='file',CCACHE_MAXSIZE='2G',CARGO_BUILD_JOBS='1',GOMAXPROCS='1',
                                 CMAKE_BUILD_PARALLEL_LEVEL='1',MAKEFILES='/run/w1700k-serial-cmake.mk')
            namespace = preflight(base,local,dest)
            if selection.cache_check:
                namespace=dict(namespace,public_archives=selection.cache_check(base,local,dest))
            if selection.selected_firmware:
                inspect_stage = ('import hashlib,json,sys; from pathlib import Path; '
                                 'print(json.dumps({p.name:hashlib.sha256(p.read_bytes()).hexdigest() '
                                 'for p in Path(sys.argv[1]).iterdir()}))')
                mounted=json.loads(subprocess.check_output(base+['/usr/bin/python3','-B','-c',inspect_stage,
                                  dest/'bin/npu-checked'],env=local,text=True))
                need(mounted==pair,'Selected mount does not contain the required pair')
                namespace=dict(namespace,mounted_firmware=mounted)
            limits = check_make(base,local,dest)
            if probe:
                save(dispatch/'probe.json',dict(lock=selection.pin,namespace=namespace,make=limits,hardware=False))
                print('Probe:',digest(dispatch/'probe.json'),flush=True)
                return
            lower = capture(tree.parent,dispatch/'lower.jsonl')
            helpers = [HERE/n for n in ('world.py','qualify.py','serial-cmake.mk')]+[selection.evidence,selection.runner,*selection.extra_helpers]
            helpers += [CK/'2026-12-03-selected-world'/n for n in
                        ('world_build.py','world_tree.py','world_inputs.py','source_cache.py','world_fit.py')]
            pins = {f.relative_to(ROOT).as_posix():digest(f) for f in helpers}
            proof = dict(lock=selection.pin,revision=revision,config=selection.config,lower=lower,helpers=pins,
                         parent_archive_roster=ROSTER,public_cache=CACHE,
                         firmware=pair,budget=budget,namespace=namespace,make=limits,invocation=os.environ['INVOCATION_ID'],
                         inherited_host_objects=False,inherited_target_objects=False,world=False,hardware=False)
            if selection.selected_firmware:
                proof['selected_firmware_receipt']=digest(selection.evidence)
            else:proof['parent_firmware']=PAIR
            if selection.source_cache:
                proof['parent_public_cache']=proof.pop('public_cache')
                proof['selected_public_cache']=namespace['public_archives']
            save(dispatch/'launch.json',proof)
            print(revision,'world admitted:',digest(dispatch/'launch.json'),flush=True)
            end=time.monotonic()+DURATION
            make=['/usr/bin/make','-j1','-C',dest,'PKG_JOBS=-j1','V=s']
            core=['/usr/bin/make','-j1','-C',PROJECT/'firmware/npu','OUT='+str(dest/'bin/npu')]
            for phase,cmd in [('core',core),('download',make+['download']),('world',make+['world'])]:
                monitored(base+cmd,local,dispatch,phase,budget,end)
                if phase=='core':
                    archive=run/'artifacts/npu'
                    members=verify_core_objects(archive)
                    need(len(members)==26 and digest(archive/'libw1700k-npu.a')==
                         '1cf89834941b57d1e8725b94924762c77c2a8ffc49394f6d0de730c6bd58304d','Wrong compiled RV32 core')
                save(dispatch/(phase+'-done.json'),dict(lock=selection.pin,phase=phase,invocation=proof['invocation']))
                print('Completed',phase,flush=True)
            phase='postflight'
            need(inventory(tree.parent)==lower and inputs(selection)[-1]==pair and
                 all(digest(ROOT/n)==p for n,p in pins.items()),'Source or producer changed')
            fit=inspect_selected(run,pair,lock,tree.name,revision,image_check=selection.image_check)
            result=dict(lock=selection.pin,launch=digest(dispatch/'launch.json'),fit=fit,hardware=False)
            if selection.radio_check:
                phase='world-radio-replay'
                result['world_radio_replay']=selection.radio_check(run,fit)
                need(all(digest(ROOT/n)==p for n,p in pins.items()),'A radio verifier changed during replay')
            save(dispatch/'world.json',result)
            print('Verified world:',digest(dispatch/'world.json'),flush=True)
        except BaseException as exc:
            save(dispatch/'failure.json',dict(phase=phase,passed=False,error=repr(exc),hardware=False))
            raise


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    mode=cli.add_mutually_exclusive_group(required=True)
    mode.add_argument('--probe',action='store_true')
    mode.add_argument('--world',action='store_true')
    cli.add_argument('--attempt',choices=('a','b','c'),default='b')
    args=cli.parse_args()
    execute(args.probe,args.attempt)
