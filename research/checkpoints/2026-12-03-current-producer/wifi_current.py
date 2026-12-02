"""Build the current wifi-scripts package and compare its payload to the selected Git and overlay sources."""
import argparse
import hashlib
import json
from pathlib import Path
import stat
import subprocess
import sys
import time
import hostapd_support as common
from producer_env import AUDIT,AUDIT_PIN,HOST,LOCK_PIN,SCRATCH,digest,directory,path_under,read_pinned,require,save,sources

sys.path.insert(0,str(HOST/'research/checkpoints/2026-12-02-current-module-link'))
import wifi_package as wifi

PREVIOUS='cbcd59140dbb4283f8a67e2b18880d6cec7bcd561811c414d059d5d102176dc4'


def roster(build,lock):
    audit,_=read_pinned(AUDIT,AUDIT_PIN);tree=audit['source']['exports']['openwrt']['trees'][1]
    cfg=set((build/'.config').read_text().splitlines())
    require('CONFIG_PACKAGE_wifi-scripts=y' in cfg,'Wi-Fi scripts not selected')
    scopes=[wifi.PKG+'/files']+([wifi.PKG+'/files-ucode'] if 'CONFIG_WIFI_SCRIPTS_UCODE=y' in cfg else [])
    expected={};project=set()
    for row in subprocess.check_output(['git','-C',build,'ls-tree','-rz',tree,'--',*scopes]).split(b'\0'):
        if not row:continue
        meta,name=row.split(b'\t',1);mode,typ,blob=meta.split()
        require(typ==b'blob' and mode in (b'100644',b'100755'),'Unexpected source type')
        expected[name.decode()]=(int(mode,8)&0o777,'git',blob.decode())
    for row in lock['openwrt']['changed_files']:
        n=row['path']
        if any(n.startswith(scope+'/') for scope in scopes):
            expected[n]=(int(row['mode'],8),'sha256',row['sha256']);project.add(n)
    found=set();wanted={}
    for scope in scopes:
        root=directory(build,scope)
        for f in root.rglob('*'):
            needmode=stat.S_IMODE(f.stat().st_mode)
            require(not f.is_symlink(),'Unexpected Wi-Fi source link')
            if f.is_dir():
                require(needmode==0o755,'Unexpected directory mode')
                continue
            n=f.relative_to(build).as_posix();require(n in expected,'Unrecorded script')
            mode,kind,value=expected[n];raw=f.read_bytes();h=hashlib.sha256(raw).hexdigest()
            blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
            require(mode==needmode and (h if kind=='sha256' else blob)==value,'Changed script or permissions: '+n)
            wanted[f.relative_to(root).as_posix()]=dict(sha256=h,mode=mode,project_change=n in project);found.add(n)
    require(found==expected.keys(),'Missing script')
    if 'CONFIG_WIFI_SCRIPTS_WPS_BUTTON_DISABLED=y' in cfg:wanted.pop('etc/rc.button/wps')
    recipe=path_under(build,wifi.PKG+'/Makefile')
    require(recipe.read_bytes()==subprocess.check_output(['git','-C',build,'show',tree+':'+wifi.PKG+'/Makefile']),
            'Wi-Fi install recipe changed')
    return wanted,digest(recipe)


def run(name):
    start=time.monotonic()
    while not (budget:=common.headroom())['passed']:
        print(json.dumps(budget),flush=True);require(time.monotonic()-start<240,'Insufficient aggregate memory');time.sleep(8)
    lock,build,_,_,_,_=sources();wanted,recipe=roster(build,lock)
    work=common.apk.new_work(directory(SCRATCH,'dec03-2cca-audit'),name);save(work/'admission.json',budget)
    archive=wifi.native(build,work)
    check=wifi.readback(build,work,archive,wanted)
    require(roster(build,lock)==(wanted,recipe),'Wi-Fi source changed during packaging')
    result=dict(source_lock_sha256=LOCK_PIN,archive_sha256=digest(archive),predecessor_apk_sha256=PREVIOUS,
                same_archive=digest(archive)==PREVIOUS,recipe_sha256=recipe,**check,package_scripts_executed=False,
                world=False,hardware=False)
    save(work/'result.json',result);print('Verified current Wi-Fi scripts:',digest(work/'result.json'),flush=True)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('name');run(cli.parse_args().name)
