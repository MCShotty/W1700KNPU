"""Admit one paired PCI continuation with frozen inputs in a device-isolated guest."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PRE = HERE.parent/'2026-12-04-radio-ready-unwind'
sys.path.insert(0,str(PRE))
from launch import AREA as LAST, ROOT, old, space

AREA = LAST.parent/'radio-start-compare'
PREV = '75361d045132a7016674d1a20a4870f9c6852e9e6715796497a056fbae5ab846'


def launch(label, diagnostic, stage=False):
    old.need(re.fullmatch('[a-z][a-z0-9-]{0,24}',label) and AREA.resolve()==AREA,'Invalid output')
    space();os.umask(0o077)
    old.need(old.sha(PRE/'EVIDENCE.json')==PREV,'Predecessor changed')
    prev=json.loads((PRE/'EVIDENCE.json').read_bytes());base=LAST/prev['runs']['chain']['label']
    old.need(old.sha(base/'inputs.json')==prev['frozen_manifest'] and
             old.sha(base/'proof/wire.json')==prev['runs']['chain']['wire'],'Wrong predecessor runtime')
    pins=json.loads((base/'inputs.json').read_bytes())
    old.need(not (stage and diagnostic),'Staging requires a fresh NPU reset')
    runtime=[HERE/'paired.py',HERE/'launch_pair.py',PRE/'EVIDENCE.json']
    if stage:runtime.append(HERE/'staging.py')
    for src in runtime:
        pins[str(src.relative_to(ROOT))]=old.sha(src)
    out=AREA/label;out.mkdir();files=out/'inputs';proof=out/'proof';files.mkdir();proof.mkdir()
    binds=[]
    for name,pin in pins.items():
        src=ROOT/name;dst=files/pin
        old.need(src.resolve().is_relative_to(ROOT) and old.sha(src)==pin,'Input drift: '+name)
        if not dst.exists():dst.write_bytes(src.read_bytes());dst.chmod(0o444)
        old.need(old.sha(dst)==pin,'Frozen copy differs');binds+=['--ro-bind',dst,src]
    (out/'inputs.json').write_text(json.dumps(pins,sort_keys=True,indent=2)+'\n')
    s=old.S;logical=s/'openwrt-upgrade-20261202';pair=s/'dec03-r38728-cold-probe/pair-main-a/logical'
    priv=s/'dec03-e5a5-audit/selected-world/current-pair-a/originals'
    py=':'.join(str(ROOT/p) for p in ('tools','tests','tests/npu','.local/npu-reset/python-lib'))
    extra=['--diagnostic',base/'proof/wire.json'] if diagnostic else []
    proc=subprocess.run(['systemd-run','--user','--wait','--service-type=exec','--unit=w1700k-tx4-joint-hif-'+label,
        '-p','Nice=19','-p','CPUQuota=100%','-p','MemoryMax=192M','-p','MemorySwapMax=0','-p','RuntimeMaxSec=1500',
        '-p','UMask=0077','-p','StandardOutput=file:'+str(out/'run.log'),'-p','StandardError=inherit',
        '--working-directory='+str(ROOT),'--setenv=WSL_DISTRO_NAME','--setenv=WSL_INTEROP',
        '--setenv=PATH=/usr/bin:/bin:/mnt/c/Windows/System32/WindowsPowerShell/v1.0',
        'taskset','-c','1','/usr/bin/python3','-B',HERE.parent/'2026-12-03-tx4-stop-ownership/admit.py',
        'bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--dev','/dev','--proc','/proc','--tmpfs','/tmp',
        '--ro-bind',pair,logical,'--ro-bind',priv,logical/'official/extracted/lib/firmware/airoha',
        '--ro-bind',priv,ROOT/'.local/npu-quiescence/firmware',*binds,'--bind',proof,proof,'--chdir',ROOT,
        '/usr/bin/env','-i','HOME=/tmp','PATH=/usr/bin:/bin','LC_ALL=C','PYTHONPATH='+py,
        'NPU_EMULATION_TIMEOUT_US=120000000','/usr/bin/python3','-B',HERE/('staging.py' if stage else 'paired.py'),proof,*extra])
    old.need(not proc.returncode,'Paired run failed; inspect '+str(out/'run.log'))
    r=json.loads((proof/'result.json').read_bytes())
    old.need(r['mode']==('diagnostic-transcript' if diagnostic else 'native-reset') and
             (r['independent_npu_caller'] if stage else r['response']['reprobes']==[-16,-16]), 'Incomplete paired run')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('label');p.add_argument('--diagnostic',action='store_true')
    p.add_argument('--stage',action='store_true')
    a=p.parse_args();launch(a.label,a.diagnostic,a.stage)
