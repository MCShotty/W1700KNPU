"""Run scoped worker regressions with no host credentials, network, or writable sources."""
import argparse
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2];STAGE=HERE.with_name('2026-12-04-npu-stage-consumer')
INGRESS=HERE.with_name('2026-12-04-rx-staging-ingress');FW=ROOT/'firmware/npu/rx-primary'


def commands(i,role):
    py=['python3','-B']
    if i==11:return [[*py,role/'test_primary_owner_report.py',INGRESS/'OWNER.json',STAGE/'OWNER_STAGE.json']]
    if i in (5,7):
        fs=[role/'primary_test_trace.c',role/'test_primary.c'] if i==5 else [role/'test_primary_sampling.c']
        defs=['-DRXP_TEST_DEFER'] if any('RXP_TEST_DEFER' in f.read_text() and 'void rxp_selected_defer0' in f.read_text() for f in fs) else []
        return [['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-DRXP_TEST',*defs,'-I',FW,FW/'primary.c',*fs,'-o','/tmp/test'],['/tmp/test']]
    return [[*py,'-m','unittest','discover','-s',role,'-p','test*.py']]


def run(i,role,stage_views,primary_views):
    ro=[Path(x) for x in ('/usr','/lib','/lib64','/bin','/etc/ld.so.cache','/etc/alternatives')]
    ro.extend(ROOT/p for p in ('research/checkpoints','firmware','tools','tests','.local/npu-reset/python-lib'))
    paths=[role,HERE,STAGE,HERE.with_name('2026-12-04-rx-reader'),HERE.with_name('2026-12-04-npu-api-workers'),INGRESS,
           HERE.with_name('2026-12-04-rx-delivery'),ROOT/'tools',ROOT/'tests',ROOT/'tests/npu',ROOT/'.local/npu-reset/python-lib']
    with TemporaryDirectory(dir='/dev/shm') as tmp:
        cmd=['bwrap','--unshare-all','--die-with-parent','--new-session','--proc','/proc','--dev','/dev','--tmpfs','/dev/shm',
             *[v for p in ro for v in ('--ro-bind',p,p)],'--ro-bind',ROOT/'.local/npu-barrier/lld/usr/lib/llvm-21/bin/lld','/linker/ld.lld',
             '--ro-bind',stage_views,'/stage-views','--ro-bind',primary_views,'/primary-views','--bind',tmp,'/tmp','--chdir',ROOT,
             '/usr/bin/env','-i','HOME=/tmp','PATH=/linker:/usr/bin:/bin','LC_ALL=C','PYTHONPATH='+':'.join(map(str,paths)),
             'RXP_ORDER_REPO='+str(ROOT),'RXP_ORDER_CACHE=/stage-views','PRIMARY_RX_VIEWS=/stage-views','PRIMARY_RX_PRIMARY_VIEWS=/primary-views','RXP_STAGE_CACHE=/stage-views',
             'RXP_PRIMARY_CACHE=/primary-views','RXP_PRIMARY_INCLUDE='+str(FW)]
        logs=''
        for c in commands(i,role):
            p=subprocess.run([*cmd,*c],capture_output=True,text=True,timeout=180)
            logs+=p.stdout+p.stderr
            if p.returncode:raise ValueError(logs[-1600:])
        n=re.search(r'^Ran (\d+) tests? in',logs,re.M);s=re.search(r'\(skipped=(\d+)\)',logs)
        return dict(passed=True,unittest_cases=int(n[1]) if n else None,optional_skips=int(s[1]) if s else 0)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--only',nargs='+',type=int);p.add_argument('--stage',required=True,type=Path)
    p.add_argument('--primary',required=True,type=Path);p.add_argument('--write',action='store_true');a=p.parse_args()
    result={};failed=[]
    for role in sorted((HERE/'workers').iterdir()):
        i=int(role.name[:2])
        if a.only and i not in a.only:continue
        try:result[role.name]=run(i,role,a.stage,a.primary);print(role.name,result[role.name],flush=True)
        except Exception as exc:print(role.name,exc,flush=True);failed.append(role.name)
    if failed:raise SystemExit('Failed: '+','.join(failed))
    if not a.only:
        blob=json.dumps(result,sort_keys=True,indent=2)+'\n';dst=HERE/'PRIMARY_UNITS.json'
        if a.write:dst.write_text(blob)
        elif dst.read_bytes()!=blob.encode():raise ValueError('Primary unit results differ')
