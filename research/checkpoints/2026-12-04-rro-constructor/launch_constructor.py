"""Freeze constructor inputs and run one reset-born pair in the existing isolated guest."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE=Path(__file__).resolve().parent
PRE=HERE.parent/'2026-12-04-radio-start-compare'
sys.path.insert(0,str(PRE))
from launch_pair import ROOT, AREA as LAST, old, space

AREA=LAST.parent/'rro-constructor'
BASE=LAST/'stage-e'
PREV='3eafd520bd464b2646ba0c12c05384825b26b26d620ecdfd1c855e1915566f98'
OBSERVER=ROOT/'.local/npu-reset/python-lib/unicorn'


def launch(label):
    old.need(re.fullmatch('[a-z][a-z0-9-]{0,19}',label) and AREA.resolve()==AREA,'Invalid output')
    space();os.umask(0o077)
    old.need(old.sha(PRE/'EVIDENCE.json')==PREV,'Different predecessor')
    prev=json.loads((PRE/'EVIDENCE.json').read_bytes())['independent_npu']
    old.need(old.sha(BASE/'inputs.json')==prev['frozen'] and old.sha(BASE/'proof/wire.json')==prev['wire'],
             'Different predecessor runtime')
    build=AREA/'build';out=AREA/label;out.mkdir();files=out/'inputs';files.mkdir();proof=out/'proof';proof.mkdir()
    so=build/'observe.so'
    cmd=['cc','-Wall','-Wextra','-Werror','-O2','-fPIC','-shared','-I'+str(OBSERVER/'include'),
         HERE/'observe.c','-L'+str(OBSERVER/'lib'),'-l:libunicorn.so.2','-o']
    subprocess.run([*cmd,so],check=True);subprocess.run([*cmd,out/'observe.check.so'],check=True)
    old.need(old.sha(so)==old.sha(out/'observe.check.so'),'Unstable observer build')
    pins=json.loads((BASE/'inputs.json').read_bytes())
    for p in [*HERE.glob('*.py'),HERE/'observe.c',PRE/'EVIDENCE.json',BASE/'proof/wire.json',
              so,build/'build.json',build/'constructor.o']:
        pins[str(p.relative_to(ROOT))]=old.sha(p)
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
    proc=subprocess.run(['systemd-run','--user','--wait','--service-type=exec','--unit=w1700k-tx4-joint-rro-'+label,
        '-p','Nice=19','-p','CPUQuota=100%','-p','MemoryMax=192M','-p','MemorySwapMax=0','-p','RuntimeMaxSec=1500',
        '-p','UMask=0077','-p','StandardOutput=file:'+str(out/'run.log'),'-p','StandardError=inherit',
        '--working-directory='+str(ROOT),'--setenv=WSL_DISTRO_NAME','--setenv=WSL_INTEROP',
        '--setenv=PATH=/usr/bin:/bin:/mnt/c/Windows/System32/WindowsPowerShell/v1.0',
        'taskset','-c','1','/usr/bin/python3','-B',HERE.parent/'2026-12-03-tx4-stop-ownership/admit.py',
        'bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--dev','/dev','--proc','/proc','--tmpfs','/tmp',
        '--ro-bind',pair,logical,'--ro-bind',priv,logical/'official/extracted/lib/firmware/airoha',
        '--ro-bind',priv,ROOT/'.local/npu-quiescence/firmware',*binds,'--bind',proof,proof,'--chdir',ROOT,
        '/usr/bin/env','-i','HOME=/tmp','PATH=/usr/bin:/bin','LC_ALL=C','PYTHONPATH='+py,
        'NPU_EMULATION_TIMEOUT_US=120000000','/usr/bin/python3','-B',HERE/'constructor.py',proof])
    old.need(not proc.returncode,'Native constructor stopped; inspect '+str(out/'run.log'))
    old.need(json.loads((proof/'result.json').read_bytes())['full_constructor'],'Incomplete constructor')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('label');launch(p.parse_args().label)
