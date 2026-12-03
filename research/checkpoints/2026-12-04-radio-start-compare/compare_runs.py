"""Run the six small differential cases in a read-only, offline process with frozen project inputs."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess

from cohorts import HERE, PRE, ROOT, digest, need

AREA=ROOT/'.local/maintenance-disk-20261204/radio-start-compare'


def comparison_sources():
    inputs=[*(HERE/n for n in ('compare_runs.py','compare_vm.py','cohorts.py')),
            PRE/'historical.py',PRE/'EVIDENCE.json',ROOT/'firmware/source-lock.json',
            HERE.parent/'2026-09-23-nonoc-flash/summary.json']
    return {str(p.relative_to(ROOT)):digest(p.read_bytes()) for p in inputs}


def run(label):
    need(re.fullmatch('[a-z][a-z0-9-]{0,24}',label) and AREA.resolve()==AREA,'Invalid output label')
    os.umask(0o077);AREA.mkdir(exist_ok=True)
    out=AREA/label;out.mkdir();frozen=out/'inputs';proof=out/'proof';frozen.mkdir();proof.mkdir()
    pins=comparison_sources();binds=[]
    for name,pin in pins.items():
        src=ROOT/name;dst=frozen/pin;b=src.read_bytes();need(digest(b)==pin,'Changed input '+name)
        dst.write_bytes(b);dst.chmod(0o444);binds+=['--ro-bind',dst,src]
    (out/'inputs.json').write_text(json.dumps(pins,sort_keys=True,indent=2)+'\n')
    subprocess.run(['systemd-run','--user','--wait','--service-type=exec','--unit=w1700k-tx4-joint-compare-'+label,
        '-p','Nice=19','-p','CPUQuota=100%','-p','MemoryMax=192M','-p','MemorySwapMax=0','-p','RuntimeMaxSec=180',
        '-p','UMask=0077','-p','StandardOutput=file:'+str(out/'run.log'),'-p','StandardError=inherit',
        '--working-directory='+str(ROOT),'taskset','-c','1','bwrap','--unshare-all','--die-with-parent',
        '--ro-bind','/','/','--dev','/dev','--proc','/proc','--tmpfs','/tmp',*binds,'--bind',proof,proof,
        '--chdir',ROOT,'/usr/bin/env','-i','HOME=/tmp','PATH=/usr/bin:/bin','LC_ALL=C',
        'PYTHONPATH='+str(ROOT/'.local/npu-reset/python-lib'),'/usr/bin/python3','-B',HERE/'compare_vm.py',
        proof/'records.json'],check=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('label')
    run(parser.parse_args().label)
