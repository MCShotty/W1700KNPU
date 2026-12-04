"""Stage and upgrade the selected firmware APK from its full locked export. All writes stay in scratch."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from unittest.mock import patch
from run_pair import AREA,BASE,HERE,LOCK,PARENT,PRE,ROOT,cold,get,need,pair,sha,write

sys.path.insert(0,str(PRE))
import select_core
p=select_core.p
sys.path.insert(0,str(HERE.parent/'2026-12-03-cold-probe'))
with patch.dict(sys.modules,{'build':cold}):
    import package_tx6 as tx6
sys.path.insert(0,str(HERE.parent/'2026-12-03-npu-txdone-return'))
import package_check
from build_firmware import stage_checked_pair,require_pair_pins

RECIPE='package/firmware/linux-firmware/airoha.mk';OLD_VERSION='20261124_p4-r2';NEW_VERSION='20261124_p4-r3'


def paths(lock):return {e['path']:e for e in lock['openwrt']['changed_files']}


def inner(out,label):
    need(os.statvfs('/').f_flag & os.ST_RDONLY,'Expected an isolated package view')
    lockfile=ROOT/'firmware/source-lock.json';lock=get(lockfile)
    before=subprocess.check_output(['git','show',PARENT+':firmware/source-lock.json'],cwd=ROOT);old=json.loads(before)
    need(hashlib.sha256(before).hexdigest()==LOCK and lock['checked_npu_rx_publish']=='owner-fences-v1' and
         lock['checked_npu_startup']==old['checked_npu_startup'],'Wrong candidate selection')
    allowed=('build_directory','checked_npu_pair','checked_npu_rx_publish','openwrt','snapshot')
    need({k:v for k,v in lock.items() if k not in allowed}=={k:v for k,v in old.items() if k not in allowed} and
         all(lock['openwrt'][k]==v for k,v in old['openwrt'].items() if k!='changed_files'),'Unrelated source change')
    a,b=paths(old),paths(lock);need(a.keys()==b.keys() and {k for k in a if a[k]!=b[k]}=={RECIPE,'version'},'Wrong changed exports')
    view=out/'source'/lock['build_directory'];new=cold.LOGICAL/'checked-pair';sha_m=sha(new/'manifest.json')
    published=get(HERE/'PAIR.json')
    need(sha_m==published['manifest'] and published['runtime']['selected_lock']==sha(lockfile) and
         published['runtime']['identical_independent_loader_runs']==3 and lock['checked_npu_pair']=={k:published[k] for k in ('code','data')} and
         all(sha(pair(AREA/label)/n)==sha(new/n) for n in ('CODE.bin','DATA.bin','manifest.json')),
         'Archive selection differs from the linked and published pair')
    for n,row in b.items():
        if n.startswith('package/kernel/mt76/patches/'):
            canonical=ROOT/'firmware/overlay/openwrt'/n
            need(sha(canonical)==row['sha256'],'Unexpected wireless source');shutil.copyfile(canonical,view/n)
    mk=view/RECIPE;raw=mk.read_bytes();line=b'VERSION:=$(PKG_VERSION)_p$(PKG_RELEASE)-r2'
    need(sha(mk)==a[RECIPE]['sha256'] and raw.count(line)==1,'Unexpected parent firmware recipe')
    mk.write_bytes(raw.replace(line,line[:-1]+b'3'));need(sha(mk)==b[RECIPE]['sha256'],'Wrong firmware recipe')
    with patch.object(p,'PREP',view):export=p.materialize(lock)
    dest=cold.LOGICAL/'deploy';submitted=dest/'bin/submission';submitted.mkdir(parents=True)
    for n in ('CODE.bin','DATA.bin','manifest.json'):shutil.copyfile(new/n,submitted/n)
    staged=stage_checked_pair(dest,submitted,'rx-ordered',expected=lock['checked_npu_pair'])
    need(staged['manifest_sha256']==sha_m and not staged['physical_acceptance'],'Wrong stage receipt')
    try:require_pair_pins(lock['checked_npu_pair'],(pair(BASE)/'CODE.bin').read_bytes(),(pair(BASE)/'DATA.bin').read_bytes())
    except ValueError:pass
    else:raise ValueError('New lock accepted predecessor payloads')
    def archive(where):
        return package_check.run(ROOT,new,where,lock_pin=sha(lockfile),manifest_pin=sha_m,prepared=view,version=NEW_VERSION)
    x=archive(out/'one');y=archive(out/'two');need(x==y,'Firmware package did not reproduce')
    prev=get(HERE.parent/'2026-12-03-cold-probe/PACKAGE.json')
    left,=(cold.AREA/'apk-main-a/out').rglob(tx6.NAME+'-*.apk');right,=(out/'one/out').rglob(tx6.NAME+'-*.apk')
    solved=tx6.solver(left,right,sha_m,parent_hash=prev['solver']['selected_archive'],previous_manifest=prev['solver']['upgraded_files'][2],
                      previous=OLD_VERSION,selected=NEW_VERSION)
    need(sha(right)==x['archive_sha256']==solved['selected_archive'] and
         solved['upgraded_files']==[lock['checked_npu_pair']['code'],lock['checked_npu_pair']['data'],sha_m],'Installed files mismatch')
    return dict(source_lock=sha(lockfile),parent_lock=LOCK,manifest=sha_m,pair=lock['checked_npu_pair'],release=lock['snapshot'],
                changed_exports=[RECIPE,'version'],package=x,repeated_archive=True,solver=solved,export=export,mt76_unchanged=True,
                selected_default_build=True,parent_refused_by_new_lock=True,full_fit=False,physical=False)


def run(label,build_label):
    need(re.fullmatch('release-[a-z]+',label) and re.fullmatch('selected-[a-z]+',build_label) and
         get(AREA/build_label/'profile.json')=={'profile':'selected'} and cold.S.is_mount(),'Wrong release inputs')
    need(min(shutil.disk_usage('/mnt/c').free-(40<<30),shutil.disk_usage('/mnt/d').free-(16<<30))>48*(1<<20),'Storage reserve')
    os.umask(0o077);out=AREA/label;out.mkdir();build=get(ROOT/'firmware/source-lock.json')['build_directory']
    need(re.fullmatch(r'\.build/openwrt-ubi2-[0-9]+-[a-z0-9]+-tx7',build),'Unexpected selected build path')
    view=out/'source'/build;view.mkdir(parents=True);shadow=AREA/build_label/'logical'
    py=':'.join(str(ROOT/k) for k in ('tools','tests','tests/npu','.local/npu-reset/python-lib'))
    cmd=['bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--proc','/proc','--dev','/dev',
         '--size',str(200<<20),'--tmpfs','/tmp','--bind',out,out,'--overlay-src',p.PREP,'--tmp-overlay',view,
         '--overlay-src',shadow,'--tmp-overlay',cold.LOGICAL,'--ro-bind',cold.ORIG,cold.LOGICAL/cold.REL,
         '--ro-bind',cold.ORIG,ROOT/'.local/npu-quiescence/firmware','--chdir',ROOT,'/usr/bin/env','-i','HOME=/tmp',
         'PATH='+str(p.TC/'bin')+':'+str(p.HOST/'bin')+':/usr/local/bin:/usr/bin:/bin','LC_ALL=C','SOURCE_DATE_EPOCH=1793145600',
         'PYTHONPATH='+py,'/usr/bin/python3','-B',__file__,label,build_label,'--inner']
    with (out/'release.log').open('xb') as f:status=subprocess.run(cmd,stdout=f,stderr=subprocess.STDOUT,timeout=540)
    need(status.returncode==0,'Package verification failed: '+str(out/'release.log'));return get(out/'release.json')


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('label');ap.add_argument('build');ap.add_argument('--inner',action='store_true')
    ap.add_argument('--write',action='store_true');args=ap.parse_args()
    if args.inner:
        os.umask(0o022);out=AREA/args.label;write(out/'release.json',inner(out,args.build))
    else:
        doc=run(args.label,args.build)
        if args.write:write(HERE/'TX7.json',doc)
        else:print(json.dumps(doc,sort_keys=True))
