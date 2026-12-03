"""Build a firmware candidate at the predecessor's stable logical paths, no staging or flash."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[3]
S=ROOT/'.local/npu-build-scratch/native-c2'
AREA=S/'dec03-r38728-cold-probe'
LOGICAL=S/'openwrt-upgrade-20261202'
REL=Path('official/extracted/lib/firmware/airoha')
ORIG=S/'dec03-e5a5-audit/selected-world/current-pair-a/originals'
HISTORY=ROOT/'.local/npu-loader-publish-20261010'
SRC=S/'dec03-e5a5-audit/board-native/linux-airoha_an7581/linux-6.18.64/drivers/net/ethernet/airoha/airoha_npu.c'


def main(label, loader):
    if not re.fullmatch('pair-[a-z0-9-]+',label) or not S.is_mount() or AREA.is_symlink():
        raise ValueError('Unadmitted output')
    os.umask(0o077)
    out=AREA/label;shadow=out/'logical'
    if not loader:
        out.mkdir();(shadow/REL).mkdir(parents=True)
    else:
        (out/'publication').mkdir()
    cmd=['bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--proc','/proc','--dev','/dev','--tmpfs','/tmp',
         '--ro-bind' if loader else '--bind',shadow,LOGICAL,'--ro-bind',ORIG,LOGICAL/REL,
         '--ro-bind',ORIG,ROOT/'.local/npu-quiescence/firmware','--chdir',ROOT]
    if loader:
        cmd+=['--bind',out/'publication',HISTORY]
    py=':'.join(str(ROOT/p) for p in ('tools','tests/npu','tests','.local/npu-reset/python-lib'))
    cmd+=['/usr/bin/env','-i','HOME=/tmp','PATH=/usr/local/bin:/usr/bin:/bin','LC_ALL=C',
          'PYTHONDONTWRITEBYTECODE=1','PYTHONPATH='+py,'/usr/bin/python3','-B']
    if loader:
        cmd += [ROOT/'tests/npu/test_checked_loader.py','--source',SRC,'--pair',LOGICAL/'checked-pair','--name','gate-loader']
    else:
        cmd += [ROOT/'tools/build_npu_pair.py','--output',LOGICAL/'checked-pair','--firmware-directory',LOGICAL/REL]
    with (out/('loader.log' if loader else 'build.log')).open('xb') as log:
        subprocess.run(cmd,check=True,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,timeout=600)
    if loader:
        d=json.loads((out/'publication/gate-loader/result.json').read_bytes())
        if not d['passed'] or len(d['cases'])!=60 or len(d['rejected_mutants'])!=8:raise ValueError('Incomplete Linux loader')
    else:
        d=json.loads((shadow/'checked-pair/manifest.json').read_bytes())
        print('built',d['code']['sha256'],d['data']['sha256'])


if __name__=='__main__':
    if len(sys.argv) not in (2,3) or len(sys.argv)==3 and sys.argv[2]!='--loader':raise SystemExit('pair-NAME [--loader]')
    main(sys.argv[1],len(sys.argv)==3)
