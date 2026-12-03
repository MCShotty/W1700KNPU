"""Freeze and admit one bounded, offline tx6 PCI replay; never talk to a physical endpoint."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
S = ROOT/'.local/npu-build-scratch/native-c2'
COLD = HERE.parent/'2026-12-03-cold-probe'
JOIN = HERE.parent/'2026-12-03-tx4-stop-ownership'
PATH = '/usr/local/bin:/usr/bin:/bin'


def launch(label, stop, fault=None):
    if bool(fault) != (stop == 'tx0-failed'):
        raise ValueError('A TX0 failure requires exactly one allocation fault')
    if not re.fullmatch('[a-z][a-z0-9-]{0,24}',label):
        raise ValueError('Invalid run label')
    sys.path.insert(0,str(ROOT/'tools'))
    import npu_successor_replay as replay
    replay.scratch_mount()
    os.umask(0o077)
    area = S/'dec03-tx6-pci-ownership'
    if area.is_symlink(): raise ValueError('Unexpected scratch link')
    area.mkdir(exist_ok=True)
    out = area/label; out.mkdir()
    proof = out/'proof'; proof.mkdir()
    frozen = out/'inputs'; frozen.mkdir()
    pins = json.loads((COLD/'HARNESS.json').read_text())
    for f in HERE.glob('*.py'):
        pins[str(f.relative_to(ROOT))] = hashlib.sha256(f.read_bytes()).hexdigest()
    binds = []
    for n, pin in pins.items():
        f = ROOT/n; data = f.read_bytes()
        if hashlib.sha256(data).hexdigest() != pin: raise ValueError('Source changed: '+n)
        dest = frozen/pin
        if not dest.exists():
            dest.write_bytes(data); dest.chmod(0o444)
        binds += ['--ro-bind',dest,f]
    (out/'inputs.json').write_text(json.dumps(pins,indent=2,sort_keys=True)+'\n')
    pair = S/'dec03-r38728-cold-probe/pair-main-a/logical'
    logical = S/'openwrt-upgrade-20261202'
    orig = S/'dec03-e5a5-audit/selected-world/current-pair-a/originals'
    py = ':'.join(str(ROOT/p) for p in ('tools','tests','tests/npu','.local/npu-reset/python-lib'))
    argv = ['systemd-run','--user','--wait','--service-type=exec','--unit=w1700k-tx4-joint-pci-'+label,
            '-p','Nice=19','-p','CPUQuota=100%','-p','MemoryMax=192M','-p','MemorySwapMax=0',
            '-p','RuntimeMaxSec=1500','-p','UMask=0077','-p','StandardOutput=file:'+str(out/'run.log'),
            '-p','StandardError=inherit','--working-directory='+str(ROOT),
            '--setenv=WSL_DISTRO_NAME','--setenv=WSL_INTEROP','--setenv=PATH='+PATH+':/mnt/c/Windows/System32/WindowsPowerShell/v1.0',
            '/usr/bin/taskset','-c','1','/usr/bin/python3','-B',JOIN/'admit.py',
            '/usr/bin/bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--dev','/dev','--proc','/proc',
            '--tmpfs','/tmp','--ro-bind',pair,logical,'--ro-bind',orig,logical/'official/extracted/lib/firmware/airoha',
            '--ro-bind',orig,ROOT/'.local/npu-quiescence/firmware',*binds,'--bind',proof,proof,'--chdir',ROOT,
            '/usr/bin/env','-i','HOME=/tmp','PATH='+PATH,'LC_ALL=C','PYTHONDONTWRITEBYTECODE=1',
            'PYTHONPATH='+py, 'NPU_EMULATION_TIMEOUT_US=120000000',
            '/usr/bin/python3','-B',HERE/'joined.py',proof,stop]
    if fault: argv += ['--fault',fault]
    subprocess.run(argv,check=True)
    if not (proof/'result.json').is_file(): raise ValueError('No terminal receipt')


if __name__ == '__main__':
    p=argparse.ArgumentParser();p.add_argument('label')
    p.add_argument('stop',choices=['mt7996_register_device','mt7996_dma_init','tx0-installed','tx0-failed'])
    p.add_argument('--fault',choices=['object','entry','descriptor'])
    args=p.parse_args();launch(args.label,args.stop,args.fault)
