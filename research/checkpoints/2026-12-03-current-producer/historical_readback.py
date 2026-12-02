"""Read an old raw transcript at its original paths without switching or writing the canonical checkout."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

import raw_matrix as raw

REV='5ded27d35ee3e875de3ae5e39eb39a506c9f1997'
FILES=('firmware/source-lock.json','firmware/build.config','firmware/overlay/openwrt/version')
BWRAP='12f8d2268caed87b5325ac1cfe5800e3914018c12549b055e9778e94a70a6f7f'
NOTE='research/checkpoints/2026-12-02-upstream-band-bypass/LOCAL-REPLAY.md'


def git(repo,*args):
    return subprocess.check_output(['git','--no-optional-locks','-C',repo,*args])


def readback(pins,profile=None):
    host=Path(git(raw.ROOT,'rev-parse','--path-format=absolute','--git-common-dir').decode().strip()).parent
    scratch=host/'.local/npu-build-scratch/native-c2'
    area=scratch/'dec03-2cca-audit';stage=scratch/'rebase-ff3d-20261202'
    box=host/'.local/npu-bwrap-xino-20261021/bin/bwrap'
    raw.pinned(box,BWRAP)
    for path in (area,stage):
        raw.need(path.resolve(strict=True)==path and path.is_dir(),'Missing registered scratch input')
    changed=set(git(host,'diff','--no-ext-diff','--no-renames','--diff-filter=MDT','--name-only','-z',
                    REV,'--','firmware','tools','tests','research').decode().split('\0'))-{''}
    raw.need(changed<=set(FILES)|{NOTE},'An older tracked input also changed; inspect before recreating its view')
    # All existing evidence remains read-only. Only the temporary oracle gets a writable directory.
    with TemporaryDirectory(prefix='historical-readback-',dir=area) as tmp:
        tmp=Path(tmp);upper=tmp/'oracle';upper.mkdir()
        cmd=[box,'--unshare-all','--die-with-parent','--ro-bind','/','/','--tmpfs','/tmp','--proc','/proc','--dev','/dev']
        outside={}
        for name in FILES:
            path=host/name;raw.need(path.resolve(strict=True)==path and path.is_file(),'Unexpected tracked input')
            outside[name]=hashlib.sha256(path.read_bytes()).hexdigest()
            f=tmp/path.name;f.write_bytes(git(host,'show',REV+':'+name))
            if name==FILES[0]:raw.pinned(f,raw.LOCK)
            cmd+=['--ro-bind',f,path]
        cmd+=['--bind',upper,stage]
        for child in sorted(stage.iterdir()):
            raw.need(child.resolve(strict=True)==child and (child.is_dir() or child.is_file()),'Unknown evidence entry')
            cmd+=['--ro-bind',child,child]
        cmd+=['--chdir',host,'/usr/bin/python3','-B',Path(raw.__file__).resolve()]
        if profile is not None:cmd+=['--profile',str(profile)]
        env=dict(PATH='/usr/local/bin:/usr/bin:/bin',HOME='/tmp',LC_ALL='C',PYTHONDONTWRITEBYTECODE='1')
        proof=subprocess.check_output([*cmd,*pins],env=env,stdin=subprocess.DEVNULL,timeout=3600)
        for name,pin in outside.items():raw.pinned(host/name,pin)
        return proof


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('--profile',type=int,choices=range(3))
    cli.add_argument('pins',nargs='+');args=cli.parse_args()
    print(readback(args.pins,args.profile).decode(),end='')
