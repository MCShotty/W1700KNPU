"""Build and stage one checked pair in a fresh isolated directory at a repeatable logical path."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[3]
SCRATCH=ROOT/'.local/npu-build-scratch/native-c2'
LOGICAL=SCRATCH/'openwrt-upgrade-20261202'
PUBLIC=Path('official/extracted/lib/firmware/airoha')
OUT=LOGICAL/'checked-pair'
FILES=('CODE.bin','DATA.bin','manifest.json')


def need(value,reason):
    if not value:raise ValueError(reason)


def inside(identity):
    sys.path.insert(0,str(ROOT/'tools'))
    import build_firmware,build_npu_pair
    here=LOGICAL.stat()
    need(identity==f'{here.st_dev}:{here.st_ino}' and os.statvfs('/').f_flag & os.ST_RDONLY and not OUT.exists(),
         'A fresh read-only-root namespace is required')
    build_npu_pair.build(OUT,firmware_directory=LOGICAL/PUBLIC)
    dest=LOGICAL/'deploy';pair=dest/'bin/submit';pair.mkdir(parents=True)
    for name in FILES:shutil.copyfile(OUT/name,pair/name)
    pins=json.loads((ROOT/'firmware/source-lock.json').read_bytes())['checked_npu_pair']
    stage=build_firmware.stage_checked_pair(dest,pair,'tx-return',expected=pins)
    need((dest/'bin/npu-checked').resolve(strict=True)==pair/'package','Pair not staged')
    (LOGICAL/'stage.json').write_text(json.dumps(stage,sort_keys=True,indent=2)+'\n')


def run(originals,where):
    originals,where=originals.resolve(strict=True),where.resolve()
    need(where.is_relative_to(SCRATCH) and originals.is_relative_to(SCRATCH) and not where.exists(),'Fresh scratch output required')
    where.mkdir(mode=0o700);shadow=where/'logical';(shadow/PUBLIC).mkdir(parents=True)
    ident=shadow.stat()
    cmd=['/usr/bin/bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--tmpfs','/tmp','--proc','/proc',
         '--dev','/dev','--bind',str(shadow),str(LOGICAL),'--ro-bind',str(originals),str(LOGICAL/PUBLIC),'--chdir',str(ROOT),
         '/usr/bin/python3','-B',str(Path(__file__).resolve()),'--inside',f'{ident.st_dev}:{ident.st_ino}']
    env=dict(PATH='/usr/local/bin:/usr/bin:/bin',HOME='/tmp',LC_ALL='C',PYTHONDONTWRITEBYTECODE='1',
             PYTHONPATH=os.pathsep.join(str(ROOT/p) for p in ('tools','tests/npu','tests','.local/npu-reset/python-lib')))
    with (where/'build.log').open('xb') as log:
        proc=subprocess.run(cmd,env=env,stdout=log,stderr=subprocess.STDOUT,timeout=660,umask=0o022)
    need(proc.returncode==0,f'RV32 build failed; see {where}/build.log')
    print({name:hashlib.sha256((shadow/'checked-pair'/name).read_bytes()).hexdigest() for name in FILES},flush=True)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('--inside');cli.add_argument('--originals',type=Path)
    cli.add_argument('--output',type=Path);args=cli.parse_args()
    if args.inside:inside(args.inside)
    elif args.originals and args.output:run(args.originals,args.output)
    else:cli.error('Specify original firmware and a fresh output directory')
