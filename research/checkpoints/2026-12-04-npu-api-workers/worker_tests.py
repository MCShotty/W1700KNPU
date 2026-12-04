"""Verify the twelve pinned deliveries and run their tests locally. No API, credentials or hardware required."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2];WORK=HERE/'workers';CK=HERE.parent
INGRESS=CK/'2026-12-04-rx-staging-ingress'
PY=['python3','-B']
GCC=['gcc','-std=c11','-Wall','-Wextra','-Werror']
PURE={
    1:[[*PY,'test_owner_artifacts.py']],
    2:[[*PY,'test_register_binding.py']],
    3:[[ *GCC,'-ffreestanding','-fPIC','-shared','rv32_indication.c','-o','/tmp/front.so'],
       [*PY,'test_rv32_indication.py','/tmp/front.so']],
    4:[[*GCC,'-pedantic','rx_aggregate.c','test_rx_aggregate.c','-o','/tmp/test'],['/tmp/test']],
    5:[[*GCC,'-O2','staging_worker.c','staging_worker_test.c','-o','/tmp/test'],['/tmp/test']],
    7:[[*PY,'-m','unittest','-v','test_tx7_rx_writer']],
    8:[[*PY,'test_gdma_retirement.py']],
    9:[[*GCC,'rx_provision.c','test_rx_provision.c','-o','/tmp/test'],['/tmp/test']],
    10:[[*PY,'-m','unittest','-v','test_txfree_provenance']],
}
COUNTS={1:7,2:11,3:5,7:7,8:18,10:16,11:5,12:6}
def sha(p):return sha256(p.read_bytes()).hexdigest()
def need(ok,msg):
    if not ok:raise ValueError(msg)


def check(args,env=None):
    p=subprocess.run(args,cwd=ROOT,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=420)
    if p.returncode:raise RuntimeError(f'{args[-2:]}: {p.returncode}\n{p.stdout[-4000:]}')
    return p.stdout


def isolated(source,commands,tmp):
    roots=['/usr','/lib','/lib64','/bin','/etc/ld.so.cache','/etc/alternatives']
    ro=[part for root in roots for part in ('--ro-bind',root,root)]
    base=['bwrap','--unshare-all','--die-with-parent','--new-session',*ro,'--dev','/dev','--proc','/proc',
          '--tmpfs','/dev/shm','--bind',tmp,'/tmp','--ro-bind',source,'/work','--chdir','/work']
    if source.name.startswith('07-'):
        base+=['--ro-bind',ROOT/'.local/npu-barrier/lld/usr/lib/llvm-21/bin','/linker',
               '--ro-bind',ROOT/'.local/npu-reset/python-lib','/pylib']
    base+=['/usr/bin/env','-i','HOME=/tmp','LC_ALL=C','PATH=/linker:/usr/bin:/bin','PYTHONPATH=/work:/pylib']
    return ''.join(check([*base,*cmd]) for cmd in commands)


def run():
    roster=json.loads((HERE/'WORKERS.json').read_bytes());rows={}
    need(len(roster['roles'])==12,'Expected exactly 12 distinct assignments')
    for i,role in enumerate(roster['roles'],1):
        name=role['role'];src=WORK/name
        need(name.startswith(f'{i:02d}-') and sorted(p.name for p in src.iterdir() if p.is_file())==sorted(role['files']) and
             all(sha(src/f)==h for f,h in role['files'].items()),'Worker source drift: '+name)
        with TemporaryDirectory(prefix='w1700k-worker-',dir='/dev/shm') as tmp:
            if i in PURE:
                log=isolated(src,PURE[i],tmp);kind='isolated source suite'
            else:
                paths=[src,HERE,INGRESS,ROOT/'tools',ROOT/'tests',ROOT/'tests/npu',ROOT/'.local/npu-reset/python-lib']
                env=dict(HOME=tmp,LC_ALL='C',PATH='/usr/local/bin:/usr/bin:/bin',PYTHONPATH=os.pathsep.join(map(str,paths)))
                if i==6:
                    data=runpy.run_path(str(CK/'2026-12-04-tx7-joint-irq/inputs.py'));data['identity']()
                    raw=data['RAW'];ld=ROOT/'.local/npu-barrier/lld/usr/lib/llvm-21/bin/ld.lld'
                    log=check([sys.executable,'-B',src/'test_primary_rx.py',raw/'manifest.json',raw/'CODE.bin',raw/'DATA.bin',
                               '--cc','clang --target=riscv32 --ld-path='+str(ld)],env)
                    need('Primary FIFO differential and stock-tail control passed' in log,'No primary differential')
                    kind='selected native primary differential'
                elif i==11:
                    env['W1700K_TRIAL_INPUTS']='ingress_inputs:selected'
                    log=check([sys.executable,'-B','-m','unittest','-v','test_many_qualify'],env)
                    kind='selected native 20-vector matrix'
                elif i==12:
                    env['W1700K_TEST_REPO']=str(ROOT)
                    log=check([sys.executable,'-B',src/'test_export_rx_raw.py'],env)
                    kind='actual loader export, verify and negative controls'
                else:raise ValueError(name)
        count=COUNTS.get(i)
        if count:
            need(re.search(r'^Ran '+str(count)+r' tests? in ',log,re.M) and re.search(r'^OK$',log,re.M)
                 and 'skipped=' not in log,'Incomplete suite for '+name)
        rows[name]=dict(passed=True,scope=kind,unittests=count)
        print(name,kind,'passed',flush=True)
    return dict(roster=sha(HERE/'WORKERS.json'),runner=sha(Path(__file__)),roles=rows,hardware=False)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');args=ap.parse_args()
    raw=json.dumps(run(),sort_keys=True,indent=2)+'\n';p=HERE/'WORKER_TESTS.json'
    if args.write:p.write_text(raw)
    else:need(p.read_bytes()==raw.encode(),'Worker verification replay differs')
