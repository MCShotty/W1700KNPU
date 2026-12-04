"""Rebuild at stable linker paths and run the actual selected loader in a disposable device-free namespace."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2]
spec=importlib.util.spec_from_file_location('cold_build',HERE.parent/'2026-12-03-cold-probe/build.py')
cold=importlib.util.module_from_spec(spec);spec.loader.exec_module(cold)
AREA=cold.S/'dec04-tx6p6-rx-order';BASE=cold.AREA/'pair-main-a'
PRE=HERE.parent/'2026-12-04-tx6p4-pending-stop'
PARENT='e8dfcad7874a5e33156ef3ef262909d66bf2c8f2'
LOCK='87bbd3400c39e197335bd367ee540cd1cdc37e1a8a0819d70926ba0b672b05ce'
def need(v,why):
    if not v:raise ValueError(why)
def get(p):return json.loads(p.read_bytes())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def write(p,d):p.write_text(json.dumps(d,indent=2,sort_keys=True)+'\n')
def pair(out):return out/'logical/checked-pair'


def loader(out):
    from test_npu_firmware_loader import run
    from loader_check import matrix,nominal
    tmp=cold.HISTORY/'gate-loader';new=cold.LOGICAL/'checked-pair';old=pair(BASE)
    old_receipt=HERE.parent/'2026-12-03-cold-probe/EVIDENCE.json'
    ref=BASE/'publication/gate-loader/result.json'
    need(sha(ref)==get(old_receipt)['terminal_sha256']['loader'] and
         sha(cold.SRC)==get(ref)['inputs'][str(cold.SRC.relative_to(ROOT))],'Changed selected kernel loader source')
    command=[sys.executable,'-B',ROOT/'tests/npu/test_checked_loader.py','--source',cold.SRC,'--pair',new,'--name','gate-loader']
    subprocess.run(command,check=True,timeout=500)
    doc=get(tmp/'result.json');matrix(doc,get(ref))
    need(sha(tmp/'test')==doc['binary_sha256'] and all(sha(tmp/m['name']/'test')==m['binary_sha256']
         for m in doc['rejected_mutants']),'Compiled loader or negative control changed')
    keep=out/'publication';(keep/'nominal').mkdir()
    for name,pin in doc['publication_output'].items():
        src=tmp/'nominal'/name;need(sha(src)==pin,'Nominal output drift');shutil.copyfile(src,keep/'nominal'/name)
    shutil.copyfile(tmp/'result.json',keep/'result.json')
    # Mix two legitimate complete revisions. Neither single-file substitution
    # may reach the first copy or the provider lifetime latch.
    env=dict(os.environ,ASAN_OPTIONS='detect_leaks=1:detect_stack_use_after_return=1')
    p=tmp/'extra-controls';p.mkdir();rows={}
    repeat=p/'nominal';repeat.mkdir()
    result=run([tmp/'test',new/'CODE.bin',new/'DATA.bin',repeat,'nominal',0],repeat/'case.log',env=env)
    need(json.loads(result.stdout)=={k:v for k,v in doc['cases'][0].items() if k!='name'} and all(
         sha(repeat/n)==pin for n,pin in doc['publication_output'].items()),'Nominal replay drift')
    nominal((new/'CODE.bin').read_bytes(),(new/'DATA.bin').read_bytes(),
            (repeat/'CODE-copied.bin').read_bytes(),(repeat/'DATA-published.bin').read_bytes())
    for label,code,data in [('new-code-old-data',new/'CODE.bin',old/'DATA.bin'),
                            ('old-code-new-data',old/'CODE.bin',new/'DATA.bin')]:
        q=p/label;q.mkdir()
        rr=run([tmp/'test',code,data,q,label,-22],q/'case.log',env=env);x=json.loads(rr.stdout)
        need(x['result']==-22 and not any(x[k] for k in ('exposed','copies','published','io_writes','module_pins'))
             and (q/'CODE-copied.bin').read_bytes()==b'\xa5'*code.stat().st_size and
             (q/'DATA-published.bin').read_bytes()==b'\xa5'*data.stat().st_size,'Mixed revision exposed')
        rows[label]=dict(input_code=sha(code),input_data=sha(data),**x)
    write(keep/'mixed.json',rows)


def launch(action,label,profile,other):
    need(cold.S.is_mount() and cold.S==cold.S.resolve() and not AREA.is_symlink(),'Wrong scratch mount')
    need(re.fullmatch('[a-z][a-z0-9-]{0,24}',label),'Invalid label')
    need(shutil.disk_usage('/mnt/c').free>40*(1<<30)+16*(1<<20) and
         shutil.disk_usage('/mnt/d').free>16*(1<<30),'Storage reserve')
    os.umask(0o077);AREA.mkdir(exist_ok=True);out=AREA/label;shadow=out/'logical'
    if action=='build':
        out.mkdir();(shadow/cold.REL).mkdir(parents=True)
        write(out/'profile.json',dict(profile=profile))
    else:need(pair(out).is_dir(),'Missing completed pair')
    cmd=['bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--dev','/dev','--proc','/proc',
         '--size',str(80<<20),'--tmpfs','/tmp','--bind' if action=='build' else '--ro-bind',shadow,cold.LOGICAL,
         '--ro-bind',cold.ORIG,cold.LOGICAL/cold.REL,'--ro-bind',cold.ORIG,ROOT/'.local/npu-quiescence/firmware']
    py=':'.join(str(ROOT/p) for p in ('tools','tests','tests/npu','.local/npu-reset/python-lib'))
    env=['--chdir',ROOT,'/usr/bin/env','-i','HOME=/tmp','LC_ALL=C','PATH=/usr/local/bin:/usr/bin:/bin',
         'PYTHONDONTWRITEBYTECODE=1','PYTHONPATH='+py,'/usr/bin/python3','-B']
    if action=='build':
        lock=out/'build-lock.json';source=ROOT/'firmware/source-lock.json'
        lock.write_bytes(subprocess.check_output(['git','show',PARENT+':firmware/source-lock.json'],cwd=ROOT)
                         if profile=='parent' else source.read_bytes())
        if profile=='parent':need(sha(lock)==LOCK,'Unexpected tx6p5 lock')
        cmd+=['--ro-bind',lock,source]
        cmd+=env+[ROOT/'tools/build_npu_pair.py','--output',cold.LOGICAL/'checked-pair','--firmware-directory',cold.LOGICAL/cold.REL]
        if profile=='ordered':cmd+=['--rx-publish']
        elif profile=='native-control':cmd+=['--no-rx-publish']
    elif action=='loader':
        (out/'publication').mkdir()
        cmd+=['--size',str(224<<20),'--tmpfs',cold.HISTORY,'--bind',out/'publication',out/'publication']+env+[__file__,'inner-loader',label]
    elif action=='matrix':
        need(other and re.fullmatch('[a-z][a-z0-9-]{0,24}',other) and (AREA/other)!=out,'Need an independent comparison')
        (out/'matrix').mkdir();cmd+=['--bind',out/'matrix',out/'matrix']+env+[ROOT/'tests/npu/test_npu_image.py','--pair',
            cold.LOGICAL/'checked-pair','--compare',pair(AREA/other),'--report',out/'matrix/result.json','-q']
    elif action=='boot':
        from loader_check import verify
        verify(out);(out/'boot').mkdir()
        env.insert(env.index('/usr/bin/python3'),'NPU_EMULATION_TIMEOUT_US=120000000')
        cmd+=['--bind',out/'boot',cold.HISTORY]+env+[ROOT/'tests/npu/test_published_loader_native.py',
            '--pair',cold.LOGICAL/'checked-pair','--publication',out/'publication/nominal','--name','rx-standard']
        cmd=['systemd-run','--user','--wait','--service-type=exec','--unit=w1700k-tx4-joint-rx-'+label,
             '-p','Nice=19','-p','CPUQuota=100%','-p','MemoryMax=192M','-p','MemorySwapMax=0',
             '-p','RuntimeMaxSec=1500','-p','UMask=0077','-p','StandardOutput=file:'+str(out/'boot/guest.log'),
             '-p','StandardError=inherit','--working-directory='+str(ROOT),'--setenv=WSL_DISTRO_NAME','--setenv=WSL_INTEROP',
             '--setenv=PATH=/usr/bin:/bin:/mnt/c/Windows/System32/WindowsPowerShell/v1.0','taskset','-c','1',
             '/usr/bin/python3','-B',HERE.parent/'2026-12-03-tx4-stop-ownership/admit.py',*cmd]
    with (out/(action+'.log')).open('xb') as log:
        status=subprocess.run(cmd,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,timeout=1530 if action=='boot' else 630)
    need(status.returncode==0,'Failed '+action+': '+str(out/(action+'.log')))
    print(action,label,'passed',flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=('build','matrix','loader','boot','inner-loader'));p.add_argument('label')
    p.add_argument('--profile',choices=('parent','native-control','ordered','selected'),default='selected');p.add_argument('--compare')
    a=p.parse_args()
    if a.action=='inner-loader':
        need(os.statvfs('/').f_flag & os.ST_RDONLY and re.fullmatch('[a-z][a-z0-9-]{0,24}',a.label),'Expected isolated loader')
        loader(AREA/a.label)
    else:launch(a.action,a.label,a.profile,a.compare)
