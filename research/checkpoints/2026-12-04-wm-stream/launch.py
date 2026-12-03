"""Admit one WM replay from verified inputs with no physical devices or network."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE=Path(__file__).resolve().parent
PRE=HERE.parent/'2026-12-04-fwdl-retirement'
sys.path.insert(0,str(PRE))
from build import AREA as PRIOR,ROOT,old,space

AREA=ROOT/'.local/maintenance-disk-20261204/wm-stream'
RUNTIME=('launch.py','stream.py','window.py','images.py','start_control.py','stream_witness.py','wm_plan.py')


def inputs():
    proof=json.loads((PRE/'EVIDENCE.json').read_bytes())['runs']['stationary']
    base=PRIOR/proof['label'];manifest=base/'inputs.json'
    old.need(old.sha(manifest)==proof['source_manifest'],'Wrong frozen predecessor')
    pins=json.loads(manifest.read_bytes())
    for f in RUNTIME:
        src=HERE/f;pins[src.relative_to(ROOT).as_posix()]=old.sha(src)
    return pins,base


def launch(label,profile,diagnostic):
    old.need(re.fullmatch('[a-z][a-z0-9-]{0,24}',label) and AREA.resolve()==AREA,'Invalid replay output')
    space();os.umask(0o077);pins,base=inputs()
    AREA.mkdir(exist_ok=True);out=AREA/label;out.mkdir();proof=out/'proof';proof.mkdir()
    frozen=out/'inputs';frozen.mkdir();binds=[]
    for name,pin in pins.items():
        src=ROOT/name;old.need(old.sha(src)==pin,'Source drift: '+name)
        f=frozen/pin
        if not f.exists():f.write_bytes(src.read_bytes());f.chmod(0o444)
        old.need(old.sha(f)==pin,'Frozen bytes differ');binds+=['--ro-bind',f,src]
    (out/'inputs.json').write_text(json.dumps(pins,sort_keys=True,indent=2)+'\n')
    s=old.S;logical=s/'openwrt-upgrade-20261202';pair=s/'dec03-r38728-cold-probe/pair-main-a/logical'
    priv=s/'dec03-e5a5-audit/selected-world/current-pair-a/originals'
    py=':'.join(str(ROOT/p) for p in ('tools','tests','tests/npu','.local/npu-reset/python-lib'))
    extra=['--diagnostic',base/'proof/wire.json'] if diagnostic else []
    subprocess.run(['systemd-run','--user','--wait','--service-type=exec','--unit=w1700k-tx4-joint-wm-'+label,
        '-p','Nice=19','-p','CPUQuota=100%','-p','MemoryMax=192M','-p','MemorySwapMax=0','-p','RuntimeMaxSec=1500',
        '-p','UMask=0077','-p','StandardOutput=file:'+str(out/'run.log'),'-p','StandardError=inherit',
        '--working-directory='+str(ROOT),'--setenv=WSL_DISTRO_NAME','--setenv=WSL_INTEROP',
        '--setenv=PATH=/usr/bin:/bin:/mnt/c/Windows/System32/WindowsPowerShell/v1.0',
        'taskset','-c','1','/usr/bin/python3','-B',HERE.parent/'2026-12-03-tx4-stop-ownership/admit.py',
        'bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--dev','/dev','--proc','/proc','--tmpfs','/tmp',
        '--ro-bind',pair,logical,'--ro-bind',priv,logical/'official/extracted/lib/firmware/airoha',
        '--ro-bind',priv,ROOT/'.local/npu-quiescence/firmware',*binds,'--bind',proof,proof,'--chdir',ROOT,
        '/usr/bin/env','-i','HOME=/tmp','PATH=/usr/bin:/bin','LC_ALL=C','PYTHONPATH='+py,
        'NPU_EMULATION_TIMEOUT_US=120000000','/usr/bin/python3','-B',HERE/'stream.py',proof,profile,*extra],check=True)
    result=json.loads((proof/'result.json').read_bytes())
    old.need(result['mode']==('diagnostic-transcript' if diagnostic else 'native-reset') and
             result['response']['profile']==profile and (proof/'stream.json').stat().st_size>0,
             'Missing terminal result or stream witness')


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('label');p.add_argument('profile',choices=('flow','hold','chain'))
    p.add_argument('--diagnostic',action='store_true');a=p.parse_args();launch(a.label,a.profile,a.diagnostic)
