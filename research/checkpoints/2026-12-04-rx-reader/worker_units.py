"""Run the hosted worker regressions with no network, credentials, private caches or writable checkout."""
import argparse
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2];SRC=ROOT/'firmware/npu/rx-reader'
INGRESS=HERE.with_name('2026-12-04-rx-staging-ingress');PRE=HERE.with_name('2026-12-04-npu-api-workers')
MODS={5:'test_credit_oracle',6:'test_station_reread',7:'test_qualify_reader_linux',8:'test_verify_reader_delta',
      10:'test_rx_irq_evidence',11:'test_singleton_schedules',12:'test_reader_caller'}


def commands(i,p):
    cc=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-I',SRC]
    if i==3:return [[*cc,p/'test_records.c','-o','/tmp/test'],['/tmp/test']]
    if i==4:return [[*cc,p/'singleton_vectors.c','-o','/tmp/test'],['/tmp/test']]
    if i==9:return [['python3','-B',p/'test_reader_boot_receipt.py',HERE/'READER_BOOT.json','--ingress',INGRESS/'BOOT.json']]
    return [['python3','-B','-m','unittest','-v',MODS[i]]]


def run(only,views):
    result={}
    for src in sorted((HERE/'workers').iterdir()):
        i=int(src.name[:2])
        if i<3 or only and i not in only:continue
        sys_ro=['/usr','/lib','/lib64','/bin','/etc/ld.so.cache','/etc/alternatives']
        base=['bwrap','--unshare-all','--die-with-parent','--new-session','--proc','/proc','--dev','/dev',
              '--tmpfs','/dev/shm',*[s for p in sys_ro for s in ('--ro-bind',p,p)]]
        source_ro=[ROOT/k for k in ('research/checkpoints','tools','tests','firmware','.local/npu-reset/python-lib')]
        paths=[src,HERE,PRE,INGRESS,PRE/'workers/11-seven-fragment-linux',*[ROOT/p for p in
               ('tools','tests','tests/npu','.local/npu-reset/python-lib')]]
        with TemporaryDirectory(dir='/dev/shm') as tmp:
            native=i in (11,12)
            cmd=[*base,*[s for p in source_ro for s in ('--ro-bind',p,p)],'--bind',tmp,'/tmp',
                 *(['--ro-bind',views,'/views'] if native else []),'--chdir',ROOT,
                 '/usr/bin/env','-i','HOME=/tmp','LC_ALL=C','PATH=/usr/bin:/bin','PYTHONPATH='+':'.join(map(str,paths)),
                 *(['RX_TEST_VIEWS=/views'] if native else [])]
            log=''
            for sub in commands(i,src):
                p=subprocess.run([*cmd,*sub],capture_output=True,text=True,timeout=120)
                log+=p.stdout+p.stderr
                if p.returncode:raise RuntimeError(src.name+': '+log[-3500:])
        groups=re.search(r'^Ran (\d+) tests? in',log,re.M)
        skips=re.search(r'\(skipped=(\d+)\)',log)
        result[src.name]=dict(passed=True,unit_tests=int(groups[1]) if groups else None,
                              optional_skips=int(skips[1]) if skips else 0)
        print(src.name,result[src.name],flush=True)
    return result


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--only',type=int,nargs='+');ap.add_argument('--write',action='store_true');args=ap.parse_args()
    with TemporaryDirectory(dir='/dev/shm') as folder:
        home=Path(folder)
        if not args.only or set(args.only)&{11,12}:
            from reader_build import published,get,need
            p=home/'build';p.mkdir();imgs,observed=published(p)
            need(observed==get(HERE/'READER_PAIR.json'),'Cannot bind test image views')
            views=home/'views';views.mkdir()
            for name,pair in zip(('selected','ingress','reader'),imgs,strict=True):
                out=views/name;out.mkdir()
                for key,blob in zip(('CODE','DATA'),pair,strict=True):(out/key).write_bytes(blob)
        result=run(args.only,home/'views')
    if not args.only:
        raw=json.dumps(result,sort_keys=True,indent=2)+'\n';p=HERE/'UNIT_CHECKS.json'
        if args.write:p.write_text(raw)
        elif p.read_bytes()!=raw.encode():raise ValueError('Worker regressions changed')
