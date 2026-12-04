"""Run the artifact unit tests in a networkless, read-only source checkout."""
import argparse
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2]
READER=HERE.with_name('2026-12-04-rx-reader');INGRESS=HERE.with_name('2026-12-04-rx-staging-ingress')
SRC=ROOT/'firmware/npu/rx-consumer'
UNITS={4:'test_gather_oracle',6:'test_gather_rollover',9:'test_stage_boot',10:'test_qualify_stage_linux.Plan',12:'test_bridge_oracle'}


def commands(i,role):
    cc=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-I',SRC]
    if i in (1,3):
        test=role/('gather_test.c' if i==1 else 'retire_test.c')
        return [[*cc,test,'-o','/tmp/test'],['/tmp/test']]
    if i==2:return [['python3','-B',role/'check_attempt.py',SRC]]
    if i==11:return [['python3','-B',role/'test_owner_stage.py',INGRESS/'OWNER.json',READER/'READER_BOOT.json',
                      READER/'HART6.json','--wire','/evidence/wire.json']]
    return [['python3','-B','-m','unittest','-v',UNITS[i]]]


def run(wire):
    report={}
    for role in sorted((HERE/'workers').iterdir()):
        i=int(role.name[:2])
        if i not in {*UNITS,1,2,3,11}:continue
        ro=[Path(p) for p in ('/usr','/lib','/lib64','/bin','/etc/ld.so.cache','/etc/alternatives')]
        ro.extend(ROOT/p for p in ('research/checkpoints','firmware/npu/rx-consumer','.local/npu-reset/python-lib'))
        py=':'.join(map(str,[role,HERE,ROOT/'.local/npu-reset/python-lib']))
        with TemporaryDirectory(dir='/dev/shm') as temp:
            base=['bwrap','--unshare-all','--die-with-parent','--new-session','--proc','/proc','--dev','/dev',
                  *[v for p in ro for v in ('--ro-bind',p,p)],'--bind',temp,'/tmp',
                  '--ro-bind',ROOT/'.local/npu-barrier/lld/usr/lib/llvm-21/bin/lld','/linker/ld.lld',
                  *(['--ro-bind',wire,'/evidence/wire.json'] if i==11 else []),'--chdir',ROOT,
                  '/usr/bin/env','-i','HOME=/tmp','PATH=/linker:/usr/bin:/bin','PYTHONPATH='+py,'LC_ALL=C']
            logs=''
            for command in commands(i,role):
                p=subprocess.run([*base,*command],capture_output=True,text=True,timeout=120)
                logs+=p.stdout+p.stderr
                if p.returncode:raise ValueError(role.name+': '+logs[-2800:])
        n=re.search(r'^Ran (\d+) tests? in',logs,re.M)
        if 'skipped=' in logs:raise ValueError(role.name+': a required test was skipped')
        report[role.name]=dict(passed=True,unittest_cases=int(n[1]) if n else None)
        print(role.name,report[role.name],flush=True)
    return report


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--wire',required=True,type=Path);ap.add_argument('--write',action='store_true')
    args=ap.parse_args();out=run(args.wire.resolve(strict=True))
    blob=json.dumps(out,sort_keys=True,indent=2)+'\n';p=HERE/'UNIT_CHECKS.json'
    if args.write:p.write_text(blob)
    elif p.read_bytes()!=blob.encode():raise ValueError('Hosted worker checks differ')
