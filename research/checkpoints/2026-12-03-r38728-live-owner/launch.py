"""Run one bounded, network-isolated complete cold-control replay from a fresh output directory."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
SCRATCH=ROOT/'.local/npu-build-scratch/native-c2'
AREA=SCRATCH/'dec03-r38728-live-owner'
PRE=HERE.parent/'2026-12-03-tx5-cold-inflight'
ADMIT=HERE.parent/'2026-12-03-tx4-stop-ownership/admit.py'
PATH='/usr/local/bin:/usr/bin:/bin'


def launch(name):
    if not re.fullmatch('[a-z][a-z0-9-]{0,25}',name):
        raise ValueError('Invalid fresh run name')
    sys.path.insert(0,str(ROOT/'tools'))
    import npu_successor_replay
    npu_successor_replay.scratch_mount()
    if not SCRATCH.is_mount() or SCRATCH.resolve()!=SCRATCH:
        raise ValueError('Not the selected scratch mount')
    AREA.mkdir(mode=0o700,exist_ok=True)
    if AREA.is_symlink():raise ValueError('Unexpected output link')
    out=AREA/name;out.mkdir(mode=0o700)
    proof=out/'proof';proof.mkdir()
    frozen=out/'inputs';frozen.mkdir()
    files=[HERE/'full_activation.py',HERE/'live_map.py',PRE/'cold_bus.py',PRE/'native_mailbox.py',PRE/'observe.c']
    binds=[];pins={}
    for f in files:
        d=frozen/f.name;shutil.copyfile(f,d);d.chmod(0o444)
        if f.read_bytes()!=d.read_bytes():raise ValueError('Source changed during freeze')
        pins[str(f.relative_to(ROOT))]=hashlib.sha256(d.read_bytes()).hexdigest()
        binds+=['--ro-bind',d,f]
    (out/'inputs.json').write_text(json.dumps(pins,sort_keys=True,indent=2)+'\n')
    pair=SCRATCH/'dec03-tx5-cold-inflight/pair-a/logical'
    logical=SCRATCH/'openwrt-upgrade-20261202'
    orig=SCRATCH/'dec03-e5a5-audit/selected-world/current-pair-a/originals'
    py=':'.join(str(ROOT/p) for p in ('tools','tests','tests/npu','.local/npu-reset/python-lib'))
    # The existing admission gate checks this unit prefix, both Windows backing volumes and host RAM.
    command=['systemd-run','--user','--wait','--service-type=exec','--unit=w1700k-tx4-joint-r38728-'+name,
             '-p','Nice=19','-p','CPUQuota=100%','-p','MemoryMax=192M','-p','MemorySwapMax=0',
             '-p','RuntimeMaxSec=5400','-p','UMask=0022','-p','StandardOutput=file:'+str(out/'run.log'),
             '-p','StandardError=inherit','--working-directory='+str(ROOT),'--setenv=WSL_DISTRO_NAME',
             '--setenv=WSL_INTEROP','--setenv=PATH='+PATH+':/mnt/c/Windows/System32/WindowsPowerShell/v1.0',
             '/usr/bin/taskset','-c','1','/usr/bin/python3','-B',ADMIT,'/usr/bin/bwrap','--unshare-all',
             '--die-with-parent','--ro-bind','/','/','--dev','/dev','--proc','/proc','--tmpfs','/tmp',
             '--ro-bind',pair,logical,'--ro-bind',orig,logical/'official/extracted/lib/firmware/airoha',
             '--ro-bind',orig,ROOT/'.local/npu-quiescence/firmware',*binds,'--bind',proof,proof,
             '--chdir',ROOT,'/usr/bin/env','-i','HOME=/tmp','PATH='+PATH,'LC_ALL=C',
             'PYTHONDONTWRITEBYTECODE=1','PYTHONPATH='+py,'NPU_EMULATION_TIMEOUT_US=120000000',
             '/usr/bin/python3','-B',HERE/'full_activation.py',proof]
    subprocess.run(command,check=True)
    report=json.loads((proof/'result.json').read_bytes())
    if report['through']!=291 or len(report['close_cases'])!=2:raise ValueError('Missing final result')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('fresh_name')
    launch(p.parse_args().fresh_name)
