"""Launch a fresh, source-pinned, network-isolated joint ownership replay."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]; RET=HERE.parent/'2026-12-03-npu-txdone-return'
SCRATCH=ROOT/'.local/npu-build-scratch/native-c2'
LOGICAL=SCRATCH/'openwrt-upgrade-20261202'
WORK=SCRATCH/'dec03-tx4-stop-ownership'
LOGIC=SCRATCH/'dec03-tx3-return-a/rv32-final-b/logical'
ORIG=SCRATCH/'dec03-e5a5-audit/selected-world/current-pair-a/originals'
FILES=[HERE/f for f in ('run.py','admit.py','cases.py','lifecycle.py','fixture_layout.py')]+[RET/f for f in ('return_peer.py','linux_return.py')]


def sha(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()


def launch(name):
    if not re.fullmatch('[a-z][a-z0-9-]{1,30}',name) or WORK.resolve(strict=True)!=WORK:
        raise ValueError('Invalid guest directory')
    key='b29287ee0a47d1eda74f60d920bf223fdc90768e3194945db0b327b1ae581c8b'
    if sha(ROOT/'firmware/source-lock.json')!=key:
        raise ValueError('Not the selected tx4 source')
    out=WORK/name;out.mkdir(mode=0o700)
    snap=out/'inputs';snap.mkdir(mode=0o700)
    proof=out/'proof';proof.mkdir(mode=0o700)
    mounts=[];pins={}
    for f in FILES:
        dest=snap/f.name
        shutil.copyfile(f,dest);dest.chmod(0o444)
        pins[str(f.relative_to(ROOT))]=sha(dest)
        if sha(f)!=pins[str(f.relative_to(ROOT))]:raise ValueError('Source changed during snapshot')
        mounts+=['--ro-bind',dest,f]
    with (out/'sources.json').open('x') as f:json.dump(pins,f,indent=2);f.write('\n')
    env='/usr/local/bin:/usr/bin:/bin'
    pylib=os.pathsep.join(str(ROOT/n) for n in ('tools','tests/npu','tests','.local/npu-reset/python-lib'))
    cmd=['systemd-run','--user','--service-type=exec','--unit=w1700k-tx4-joint-'+name,'--working-directory='+str(ROOT),
         '-p','UMask=0022','-p','Nice=19','-p','MemoryMax=192M','-p','MemorySwapMax=0','-p','CPUQuota=100%',
         '-p','RuntimeMaxSec=1800','-p','StandardOutput=file:'+str(out/'run.log'),'-p','StandardError=inherit',
         '--setenv=WSL_DISTRO_NAME','--setenv=WSL_INTEROP','--setenv=PATH='+env+':/mnt/c/Windows/System32/WindowsPowerShell/v1.0',
         '/usr/bin/taskset','-c','1','/usr/bin/python3','-B',HERE/'admit.py','/usr/bin/bwrap','--unshare-all','--die-with-parent',
         '--ro-bind','/','/','--dev','/dev','--proc','/proc','--tmpfs','/tmp',
         '--ro-bind',LOGIC,LOGICAL,'--ro-bind',ORIG,LOGICAL/'official/extracted/lib/firmware/airoha',
         '--ro-bind',ORIG,ROOT/'.local/npu-quiescence/firmware',*mounts,'--bind',proof,proof,'--chdir',ROOT,
         '/usr/bin/env','-i','HOME=/tmp','PATH='+env,'PYTHONDONTWRITEBYTECODE=1','PYTHONPATH='+pylib,
         'NPU_EMULATION_TIMEOUT_US=120000000','LC_ALL=C','/usr/bin/python3','-B',HERE/'cases.py',proof,
         'private','host','running','inflight']
    subprocess.run(cmd,check=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('name')
    launch(parser.parse_args().name)
