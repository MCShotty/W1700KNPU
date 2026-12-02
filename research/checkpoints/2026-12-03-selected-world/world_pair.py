"""Clean-compile and stage the r38721 checked firmware for an isolated world, keeping prior output read-only."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from world_inputs import AREA, HOST, LOCK, ROOT, SAFE, SCRATCH, digest, known, need, save, sources

PARENT=SCRATCH/'openwrt-upgrade-20261202'
PUBLIC=Path('official/extracted/lib/firmware/airoha')
PAIR=PARENT/'checked-pair'
MANIFEST='9477d41f2d6af41e2968886a17dd7adb9cb035e66c21bbfb3ceb8373cdd43ad6'
FILES={'CODE.bin':('en7581_MT7996_npu_rv32.bin','e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643',
                   'e6bc914ccc087e963a431279fc5759006e7449183da63b97a4c4f9770ae6e525'),
       'DATA.bin':('en7581_MT7996_npu_data.bin','61a75afb052feed2ceb2f3023e16f50317c05c78f9c8e564bf01924ce39c7ec1',
                   'ad905cb06b54b4f3f84308895c8de1bf9296ccec799bc20ef5aef0d14e000512')}


def inputs(manifest):
    n=0
    for name,pin in manifest['inputs'].items():
        if name.startswith('.local/'):
            need((HOST/name).parent==PARENT/PUBLIC and (HOST/name).name in {v[0] for v in FILES.values()},'Unexpected original source')
        else:
            known(ROOT/name,pin);n+=1
    need(n==274,'Wrong project source roster')
    return n


def inside(identity):
    sys.path.insert(0,str(HOST/'tools'))
    import build_firmware as build
    known(HOST/'firmware/source-lock.json',LOCK)
    here=PARENT.stat()
    need(identity==f'{here.st_dev}:{here.st_ino}' and bool(os.statvfs('/').f_flag & os.ST_RDONLY)
         and not PAIR.exists() and not (PARENT/'deploy').exists(),'Not the isolated, empty firmware workspace')
    subprocess.run(['/usr/bin/python3','-B',HOST/'tools/build_npu_pair.py','--output',PAIR,'--firmware-directory',PARENT/PUBLIC],
                   check=True,timeout=600,umask=0o022)
    dest=PARENT/'deploy';copy=dest/'bin/fresh';copy.mkdir(parents=True)
    for name,pin in [(k,v[2]) for k,v in FILES.items()]+[('manifest.json',MANIFEST)]:
        shutil.copyfile(known(PAIR/name,pin),copy/name)
    receipt=build.stage_checked_pair(dest,copy,'world')
    need((dest/'bin/npu-checked').resolve(strict=True)==copy/'package' and receipt['manifest_sha256']==MANIFEST,
         'Wrong native stager result')
    save(PARENT/'stage.json',receipt)


def run(name):
    build,box=sources()
    need(SAFE.fullmatch(name),'Unsafe name')
    old=json.loads(known(PAIR/'manifest.json',MANIFEST).read_bytes());n=inputs(old)
    ref=SCRATCH/'rebase-ff3d-20261202/official-snapshot/selected-components/root/lib/firmware/airoha'
    work=AREA/name;work.mkdir(mode=0o700);shadow=work/'logical';(shadow/PUBLIC).mkdir(parents=True);originals=work/'originals';originals.mkdir()
    for dest,pin,_ in FILES.values():
        shutil.copyfile(known(ref/dest,pin),originals/dest);known(originals/dest,pin)
    cmd=[box,'--unshare-all','--die-with-parent','--ro-bind','/','/','--tmpfs','/tmp','--proc','/proc','--dev','/dev']
    for x in ('tools','firmware','tests'):cmd+=['--ro-bind',ROOT/x,HOST/x]
    ident=shadow.stat()
    cmd+=['--bind',shadow,PARENT,'--ro-bind',originals,PARENT/PUBLIC,'--chdir',HOST,'/usr/bin/python3','-B',Path(__file__).resolve(),
          '--inside',f'{ident.st_dev}:{ident.st_ino}']
    env=dict(PATH='/usr/local/bin:/usr/bin:/bin',HOME='/tmp',LC_ALL='C',PYTHONDONTWRITEBYTECODE='1',
             PYTHONPATH=os.pathsep.join(str(HOST/x) for x in ('tools','tests/npu','tests','.local/npu-reset/python-lib')))
    with (work/'build.log').open('xb') as log:
        result=subprocess.run(cmd,env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,timeout=650)
    need(result.returncode==0,'Clean RV32 compile/stager failed: '+str(work/'build.log'))
    out=shadow/'checked-pair';staged=shadow/'deploy/bin/fresh/package'
    known(out/'manifest.json',MANIFEST);known(staged/'w1700k-npu-pair.json',MANIFEST);known(PAIR/'manifest.json',MANIFEST)
    need(json.loads((shadow/'stage.json').read_bytes())['manifest_sha256']==MANIFEST and
         (shadow/'deploy/bin/npu-checked').resolve(strict=True)==staged,'Wrong packaged manifest or stage')
    for key,(installed,_,pin) in FILES.items():
        for f in (out/key,PAIR/key,staged/installed):known(f,pin)
    for rel,pin in old['host_inputs'].items():
        f=(HOST/rel).relative_to(PAIR);known(out/f,pin);known(PAIR/f,pin)
        need((out/f).stat().st_ino!=(PAIR/f).stat().st_ino,'Reused old host fixture')
    for key,row in old['components'].items():
        f=(HOST/old['symbol_files'][key]).relative_to(PAIR)
        need(Path(row['path'])==PAIR/f,'Unbound ELF path')
        known(out/f,row['sha256']);known(PAIR/f,row['sha256'])
        need((out/f).stat().st_ino!=(PAIR/f).stat().st_ino,'Reused old component ELF')
    need(len(old['components'])==21 and len(old['host_inputs'])==2 and inputs(old)==n and sources()[0]==build,'Incomplete or changed compile inputs')
    save(work/'result.json',dict(format='w1700k-world-pair-stage-v1',source_lock_sha256=LOCK,project_inputs=n,
         compiled_components=len(old['components']),host_fixtures=len(old['host_inputs']),hooks=len(old['hooks']),sections=len(old['sections']),
         original_inputs={v[0]:v[1] for v in FILES.values()},staged={v[0]:v[2] for v in FILES.values()}|{'w1700k-npu-pair.json':MANIFEST},
         private_compile=True,stager_sha256=digest(ROOT/'tools/build_firmware.py'),world=False,hardware=False))
    print('Fresh world firmware:',digest(work/'result.json'),flush=True)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('name',nargs='?');cli.add_argument('--inside')
    a=cli.parse_args()
    if a.inside:inside(a.inside)
    elif a.name:run(a.name)
    else:cli.error('Give a fresh output name')
