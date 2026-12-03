"""Freeze the reviewed host harness and run one bounded, offline retirement replay."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from build import AREA,HERE,ROOT,old,space
OLD=HERE.parent/'2026-12-03-tx6p1-radio-response'
sys.path.insert(0,str(OLD))
from crosscheck import REPLAY,runtime_binding
from rom_asset import digest,need


def launch(label,profile,diagnostic=False):
    need(re.fullmatch('[a-z][a-z0-9-]{0,24}',label),'Invalid run label');space()
    os.umask(0o077)
    base=ROOT/'.local/maintenance-disk-20261203/radio-response-runs/v3-patch-ok'
    reference=json.loads((OLD/'EVIDENCE.json').read_bytes())
    need(runtime_binding(base)==reference['reviewed_runtime'],'Wrong parent runtime')
    prefix=OLD.relative_to(ROOT).as_posix()+'/'
    pins={k:v for k,v in json.loads((base/'inputs.json').read_bytes()).items()
          if not k.startswith(prefix) or k[len(prefix):] in REPLAY}
    for f in (HERE/'launch.py',HERE/'replay.py',HERE/'retire_witness.py',OLD/'wm_input.py',
              OLD/'crosscheck.py',ROOT/'firmware/source-lock.json'):
        pins[f.relative_to(ROOT).as_posix()]=digest(f)
    out=AREA/label;out.mkdir()
    for sub in ('proof','inputs'):(out/sub).mkdir()
    binds=[]
    for name,pin in pins.items():
        src=ROOT/name;data=src.read_bytes();f=out/'inputs'/pin
        if not f.exists():f.write_bytes(data);f.chmod(0o444)
        need(digest(f)==pin,'Frozen source mismatch: '+name);binds+=['--ro-bind',f,src]
    (out/'inputs.json').write_text(json.dumps(pins,sort_keys=True,indent=2)+'\n')
    s=old.S;logical=s/'openwrt-upgrade-20261202'
    pair=s/'dec03-r38728-cold-probe/pair-main-a/logical'
    priv=s/'dec03-e5a5-audit/selected-world/current-pair-a/originals'
    py=':'.join(str(ROOT/p) for p in ('tools','tests','tests/npu','.local/npu-reset/python-lib'))
    extra=['--diagnostic',base/'proof/wire.json'] if diagnostic else []
    proof=out/'proof'
    subprocess.run(['systemd-run','--user','--wait','--service-type=exec','--unit=w1700k-tx4-joint-retire-'+label,
        '-p','Nice=19','-p','CPUQuota=100%','-p','MemoryMax=192M','-p','MemorySwapMax=0','-p','RuntimeMaxSec=1500',
        '-p','UMask=0077','-p','StandardOutput=file:'+str(out/'run.log'),'-p','StandardError=inherit',
        '--working-directory='+str(ROOT),'--setenv=WSL_DISTRO_NAME','--setenv=WSL_INTEROP',
        '--setenv=PATH=/usr/bin:/bin:/mnt/c/Windows/System32/WindowsPowerShell/v1.0',
        'taskset','-c','1','/usr/bin/python3','-B',HERE.parent/'2026-12-03-tx4-stop-ownership/admit.py',
        'bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--dev','/dev','--proc','/proc','--tmpfs','/tmp',
        '--ro-bind',pair,logical,'--ro-bind',priv,logical/'official/extracted/lib/firmware/airoha',
        '--ro-bind',priv,ROOT/'.local/npu-quiescence/firmware',*binds,'--bind',proof,proof,'--chdir',ROOT,
        '/usr/bin/env','-i','HOME=/tmp','LC_ALL=C','PATH=/usr/bin:/bin','PYTHONPATH='+py,
        'NPU_EMULATION_TIMEOUT_US=120000000','/usr/bin/python3','-B',HERE/'replay.py',proof,profile,*extra],check=True)
    result=json.loads((proof/'result.json').read_bytes())
    need(result['mode']==('diagnostic-transcript' if diagnostic else 'native-reset') and
         result['response']['profile']==profile and not result['hardware'],'Wrong terminal replay result')


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('label');p.add_argument('profile',choices=('split','stationary'))
    p.add_argument('--diagnostic',action='store_true');a=p.parse_args();launch(a.label,a.profile,a.diagnostic)
