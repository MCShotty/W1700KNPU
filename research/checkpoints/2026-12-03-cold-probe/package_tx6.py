"""Stage, package and normally upgrade the selected NPU bundle in offline scratch."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from build import ROOT,S,AREA,REL,ORIG,LOGICAL

PARENT=S/'dec03-3e26-sync/resume-b/native-apk'
PARENT_HASH='06217781406c5638c65b2ab9b8b55d8721981a5ee94f5ab10ec2c57fd3cec5b8'
NAME='airoha-en7581-mt7996-npu-firmware'
NEW='20261124_p4-r2'
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()


def need(ok,msg):
    if not ok:raise ValueError(msg)


def stage():
    from build_firmware import stage_checked_pair
    need(os.statvfs('/').f_flag & os.ST_RDONLY,'Stage in isolated namespace')
    dest=LOGICAL/'deploy';out=dest/'bin/submit';out.mkdir(parents=True)
    for name in ('CODE.bin','DATA.bin','manifest.json'):
        shutil.copyfile(LOGICAL/'checked-pair'/name,out/name)
    pins=json.loads((ROOT/'firmware/source-lock.json').read_bytes())['checked_npu_pair']
    stage_checked_pair(dest,out,'tx6',expected=pins)


def solver(before,after,manifest,*,parent_hash=PARENT_HASH,previous_manifest='caad0d2da0fda7a85d1faa19c6f497fab2da8a6e29fe78f9afbc8bcb9a212f37',
           previous='20261124_p4-r1',selected=NEW):
    tools=ROOT/'.build/merged-openwrt';apk=tools/'staging_dir/host/bin/apk'
    deps=tools/'bin/targets/airoha/an7581/packages'
    need(os.statvfs('/').f_flag & os.ST_RDONLY and sha(before)==parent_hash,'Invalid solver environment')
    def call(*args):
        return subprocess.check_output([apk,'--no-network','--no-cache','--allow-untrusted',*args],
                                       text=True,timeout=60,stderr=subprocess.PIPE)
    root=Path('/tmp/tx6-root');root.mkdir()
    def index(n,p):
        d=Path('/tmp')/n;d.mkdir();items=[]
        for f in (p,deps/'libc-1.2.6-r5.apk',deps/'libgcc1-14.4.0-r5.apk'):
            to=d/f.name;shutil.copyfile(f,to);items.append(to)
        idx=d/'packages.adb';call('mkndx','-o',idx,*items);return idx
    a,b=index('previous',before),index('current',after)
    base=['--root',root,'--arch','aarch64_cortex-a53','--repositories-file','/dev/null']
    flags=['--no-scripts','--no-commit-hooks']
    call(*base,'--repository',a,'add','--initdb','--usermode',*flags,NAME)
    files=root/'lib/firmware/airoha'
    start=sha(files/'w1700k-npu-pair.json')
    need(start==previous_manifest,'Wrong starting bundle')
    call(*base,'--repository',b,'upgrade',*flags)
    pins=json.loads((ROOT/'firmware/source-lock.json').read_bytes())['checked_npu_pair']
    final=[sha(files/n) for n in ('en7581_MT7996_npu_rv32.bin','en7581_MT7996_npu_data.bin','w1700k-npu-pair.json')]
    need(final==[pins['code'],pins['data'],manifest],'Normal solver upgrade did not select all three payloads')
    return dict(previous=previous,selected=selected,previous_archive=sha(before),selected_archive=sha(after),
                previous_manifest=start,upgraded_files=final,installed_on_router=False,scripts_executed=False)


def main(pair_label,output):
    need(re.fullmatch('pair-[a-z0-9-]+',pair_label) and re.fullmatch('apk-[a-z0-9-]+',output) and S.is_mount(),'Bad scope')
    project=ROOT;shadow=AREA/pair_label/'logical';pair=shadow/'checked-pair';out=AREA/output
    lock=ROOT/'firmware/source-lock.json';pin=sha(lock);manifest=sha(pair/'manifest.json')
    build=AREA/'selected'/json.loads(lock.read_bytes())['build_directory']
    need(pin=='0aaa2a6921a5953ab0f4519520615fe9dfeb98e8c17ec502c9a135fac7e7c53a' and
         (build/'.config').read_bytes()==(ROOT/'firmware/build.config').read_bytes(),'Unprepared tx6')
    box=['bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--proc','/proc','--dev','/dev','--tmpfs','/tmp']
    py=':'.join(str(ROOT/p) for p in ('tools','tests','tests/npu','.local/npu-reset/python-lib'))
    env=['/usr/bin/env','-i','HOME=/tmp','PATH=/usr/local/bin:/usr/bin:/bin','LC_ALL=C','PYTHONPATH='+py,
         'PYTHONDONTWRITEBYTECODE=1','/usr/bin/python3','-B',Path(__file__).resolve()]
    (shadow/'deploy').mkdir(mode=0o700)
    subprocess.run([*box,'--ro-bind',shadow,LOGICAL,'--ro-bind',ORIG,LOGICAL/REL,
                    '--bind',shadow/'deploy',LOGICAL/'deploy',*env,'--stage'],check=True,timeout=120)
    sys.path.insert(0,str(ROOT/'research/checkpoints/2026-12-03-npu-txdone-return'))
    import package_check
    native=package_check.run(project,pair,out,lock_pin=pin,manifest_pin=manifest,prepared=build,version=NEW)
    old,=list((PARENT/'out').rglob(NAME+'-*.apk'));new,=list((out/'out').rglob(NAME+'-*.apk'))
    verified=json.loads(subprocess.check_output([*box,*env,'--solver',old,new,manifest],timeout=150))
    report=dict(native=native,solver=verified)
    with (out/'result.json').open('x') as f:print(json.dumps(report,indent=2),file=f)
    print('Native package and upgrade verified',new.name,native['archive_sha256'])


if __name__=='__main__':
    if sys.argv[1]=='--stage':stage()
    elif sys.argv[1]=='--solver':print(json.dumps(solver(Path(sys.argv[2]),Path(sys.argv[3]),sys.argv[4])))
    else:main(*sys.argv[1:])
