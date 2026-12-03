"""Admit and freeze one offline probe run on the designated native scratch mount."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
S=ROOT/'.local/npu-build-scratch/native-c2'
AREA=S/'dec03-r38728-cold-probe'
PRE=HERE.parent/'2026-12-03-tx5-cold-inflight'
CLOSE=HERE.parent/'2026-12-03-tx4-rro-close'
JOIN=HERE.parent/'2026-12-03-tx4-stop-ownership'
PATH='/usr/local/bin:/usr/bin:/bin'


def launch(label, candidate, standard=False):
    if not re.fullmatch('[a-z][a-z0-9-]{0,25}',label):
        raise ValueError('Invalid run label')
    sys.path.insert(0,str(ROOT/'tools'))
    import npu_successor_replay
    npu_successor_replay.scratch_mount()
    if not S.is_mount() or S.resolve()!=S or AREA.is_symlink():raise ValueError('Wrong scratch mount')
    os.umask(0o077)
    AREA.mkdir(exist_ok=True)
    out=AREA/label;out.mkdir();proof=out/'proof';proof.mkdir()
    frozen=out/'inputs';frozen.mkdir();binds=[];pins={}
    for f in (HERE/'probe.py',HERE/'probe_arm.py',HERE/'launch.py',HERE/'attached_rx.py',PRE/'cold_bus.py',
              ROOT/'tests/npu/test_bootstrap_v2_composition.py',ROOT/'tests/npu/test_npu_raw_pair.py',
              ROOT/'tests/npu/test_published_loader_native.py',ROOT/'tools/npu_image.py',
              CLOSE/'host_close.py',CLOSE/'linked.py',JOIN/'lifecycle.py'):
        d=frozen/f.name;data=f.read_bytes();d.write_bytes(data);d.chmod(0o444)
        pins[str(f.relative_to(ROOT))]=hashlib.sha256(data).hexdigest()
        binds+=['--ro-bind',d,f]
    (out/'inputs.json').write_text(json.dumps(pins,sort_keys=True,indent=2)+'\n')
    if candidate and (len(candidate)!=3 or not re.fullmatch('pair-[a-z0-9-]+',candidate[0]) or
                      not all(re.fullmatch('[a-f0-9]{64}',v) for v in candidate[1:])):
        raise ValueError('Pass the pair label, frozen manifest and Linux loader receipt')
    pair=AREA/candidate[0]/'logical' if candidate else S/'dec03-tx5-cold-inflight/pair-a/logical'
    logical=S/'openwrt-upgrade-20261202'
    if candidate:
        loader=AREA/candidate[0]/'publication/gate-loader'
        for f,pin in ((pair/'checked-pair/manifest.json',candidate[1]),(loader/'result.json',candidate[2])):
            if hashlib.sha256(f.read_bytes()).hexdigest()!=pin:raise ValueError('Changed candidate input')
    if standard and not candidate:raise ValueError('Standard check requires the selected pair')
    orig=S/'dec03-e5a5-audit/selected-world/current-pair-a/originals'
    py=':'.join(str(ROOT/p) for p in ('tools','tests','tests/npu','.local/npu-reset/python-lib'))
    cmd=['systemd-run','--user','--wait','--service-type=exec','--unit=w1700k-tx4-joint-probe-'+label,
         '-p','Nice=19','-p','CPUQuota=100%','-p','MemoryMax=192M','-p','MemorySwapMax=0',
         '-p','RuntimeMaxSec=1500','-p','UMask=0077','-p','StandardOutput=file:'+str(out/'run.log'),'-p','StandardError=inherit',
         '--working-directory='+str(ROOT),'--setenv=WSL_DISTRO_NAME','--setenv=WSL_INTEROP',
         '--setenv=PATH='+PATH+':/mnt/c/Windows/System32/WindowsPowerShell/v1.0',
         '/usr/bin/taskset','-c','1','/usr/bin/python3','-B',JOIN/'admit.py',
         '/usr/bin/bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--dev','/dev','--proc','/proc',
         '--tmpfs','/tmp','--ro-bind',pair,logical,'--ro-bind',orig,logical/'official/extracted/lib/firmware/airoha',
         '--ro-bind',orig,ROOT/'.local/npu-quiescence/firmware',*binds,'--bind',proof,proof,
         *(['--bind',proof,ROOT/'.local/npu-loader-publish-20261010'] if standard else []),'--chdir',ROOT,
         '/usr/bin/env','-i','HOME=/tmp','PATH='+PATH,'LC_ALL=C','PYTHONDONTWRITEBYTECODE=1',
         'PYTHONPATH='+py,'NPU_EMULATION_TIMEOUT_US=120000000','/usr/bin/python3','-B']
    if standard:
        cmd+=[ROOT/'tests/npu/test_published_loader_native.py','--pair',logical/'checked-pair',
              '--publication',loader/'nominal','--name','tx6-standard']
        result=proof/'tx6-standard/result.json'
    else:
        cmd += [HERE/'probe.py',proof]+(['--candidate',*candidate] if candidate else [])
        result=proof/'result.json'
    subprocess.run(cmd,check=True)
    if not result.is_file():raise ValueError('No terminal run result')


if __name__=='__main__':
    args=sys.argv[2:];std=bool(args and args[-1]=='--standard')
    launch(sys.argv[1],args[:-1] if std else args,std)
