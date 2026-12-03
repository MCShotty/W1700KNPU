"""Check the complete selected export in a copy-on-write view and build both core kmod APKs."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from rebuild import AREA, BASE, HERE, M, PATCH, ROOT, S, need, sha
from selection import FIXED, LOCK, PARENT, PARENT_LOCK

PREP=S/'dec03-r38728-cold-probe/selected/.build/openwrt-ubi2-20261203-3e26-tx6'
KBUILD=S/'current-2cca-kernel-c/kbuild'
ABI=S/'dec03-e5a5-audit/e5a5-package-abi-a/kernel-meta/.vermagic'
PKG='package/kernel/mt76'; NAME='kmod-mt76-core'
LINK=HERE.parent/'2026-12-02-current-module-link'
TC=ROOT/'.build/merged-openwrt/staging_dir/toolchain-aarch64_cortex-a53_gcc-14.4.0_musl'
HOST=TC.parent/'host'
PKGPATH=PKG+'/Makefile'
sha_bytes=lambda b:hashlib.sha256(b).hexdigest()


def git(repo,*args,**kwargs):
    return subprocess.check_output(['git','-C',repo,*args],**kwargs)


def native_kmod(folder,core,stamp):
    sys.path.insert(0,str(LINK))
    import apk_stage as apk
    from verify_merged_image import KMOD_OBJCOPY_ARGS
    folder.mkdir();src=folder/'src';src.mkdir();shutil.copyfile(core,src/'mt76.ko')
    deps=S/'ff3d-kmods-a/packages'
    need(sha(deps/'result.json')=='718a85dc543e249ca0694099b1a933cc8391250ba87a4ffc236602cd57a84801'
         and ABI.read_text().strip()=='5885329a92085617fefd000dd7650e1e','Dependency closure/ABI drift')
    info=folder/'stage/pkginfo';info.mkdir(parents=True)
    for pkg,pin in [('kmod-mac80211','d2d6a900da804e7ff6ed9aa11265d86a1239782c8a46b7475df1651d3e32ee6b'),
                    ('kmod-airoha-eth','816c00055b50f54144b631ed7b248f9a8c5e71568982609d37541ee4fb7ca1f1')]:
        f=deps/'stage/pkginfo'/(pkg+'.provides');need(sha(f)==pin,'Changed native dependency exports')
        shutil.copyfile(f,info/f.name)
    command=apk.make_args(PREP,folder,PKG,src,stamp,['LINUX_DIR='+str(KBUILD),'BUILD_VARIANT='])
    for target,extra in [('list',[]),('archive',['NPU_PACKAGE='+NAME])]:
        p=subprocess.run(command+extra+['npu-package-'+target],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=180)
        (folder/(target+'.log')).write_bytes(p.stdout)
        need(p.returncode==0,'Native package '+target+' failed: '+p.stdout.decode(errors='replace')[-800:])
        if target=='list':
            fields,=[line.split('|') for line in p.stdout.decode().splitlines() if line.startswith('npu-package|'+NAME+'|')]
            archive=Path(fields[2]);need(archive.is_relative_to(folder/'out'),'Unbound archive output')
    meta=apk.apk_metadata(archive)['info']
    dest=folder/'extract';dest.mkdir()
    subprocess.run([HOST/'bin/apk','--no-network','--allow-untrusted','extract','--no-chown','--destination',dest,archive],check=True)
    installed,=list(dest.rglob('*.ko')); expected=folder/'expected.ko'
    subprocess.run([TC/'bin/aarch64-openwrt-linux-musl-objcopy',*KMOD_OBJCOPY_ARGS,core,expected],check=True)
    need(meta['name']==NAME and meta['arch']=='aarch64_cortex-a53' and
         ('kernel=6.18.64~'+ABI.read_text().strip()+'-r1') in meta['depends'] and
         installed.relative_to(dest).as_posix()=='lib/modules/6.18.64/mt76.ko' and
         expected.read_bytes()==installed.read_bytes(),'Wrong native module, platform or kernel ABI')
    return dict(archive=archive.name,sha256=sha(archive),version=meta['version'],module=sha(core),
                installed=sha(installed),depends=meta['depends'])


def materialize(lock):
    receipts={}
    components={(x['tree'],x['destination']):ROOT/x['source'] for x in lock['component_sources']}
    for name,base,repo in [('openwrt',lock['openwrt']['base'],PREP),('luci',lock['luci']['base'],PREP/'feeds/luci')]:
        with tempfile.TemporaryDirectory() as tmp:
            t=Path(tmp);objects=t/'objects';objects.mkdir()
            orig=git(repo,'rev-parse','--path-format=absolute','--git-path','objects').decode().strip()
            env=dict(os.environ,GIT_OBJECT_DIRECTORY=str(objects),GIT_ALTERNATE_OBJECT_DIRECTORIES=orig,GIT_INDEX_FILE=str(t/'index'))
            git(repo,'read-tree',base,env=env)
            git(repo,'apply','--cached','--whitespace=nowarn',ROOT/'firmware/patches'/(name+'.patch'),env=env)
            tree=git(repo,'write-tree',env=env).decode().strip()
            if name=='openwrt':
                # The preceding build already owns every other exported file.
                (PREP/PKGPATH).write_bytes(git(repo,'show',tree+':'+PKGPATH,env=env))
                shutil.copyfile(PATCH,PREP/PKG/'patches'/PATCH.name)
                shutil.copyfile(ROOT/'firmware/overlay/openwrt/version',PREP/'version')
            for x in lock[name]['changed_files']:
                f=repo/x['path']; export=ROOT/'firmware/overlay'/name/x['path']
                need(f.is_file() and not f.is_symlink() and (f.stat().st_mode&0o777)==int(x['mode'],8)
                     and sha(f)==x['sha256'],'Prepared export drift: '+x['path'])
                src=components.get((name,x['path']),export)
                content=src.read_bytes() if src.is_file() else git(repo,'show',tree+':'+x['path'],env=env)
                need(sha_bytes(content)==x['sha256'],'Canonical export drift: '+x['path'])
            receipts[name]=dict(base=base,patched_tree=tree,checked_paths=len(lock[name]['changed_files']))
    for c in lock['component_sources']:
        need(sha(PREP/c['destination'])==sha(ROOT/c['source'])==c['sha256'],'NPU component drift')
    for feed,entry in lock['feeds'].items():
        need(git(PREP/'feeds'/feed,'rev-parse','HEAD').decode().strip()==entry['commit'],'Feed revision drift')
    shutil.copyfile(ROOT/'firmware/build.config',PREP/'.config')
    subprocess.run(['make','-s','-j1','defconfig'],cwd=PREP,check=True,timeout=300)
    need((PREP/'.config').read_bytes()==(ROOT/'firmware/build.config').read_bytes(),'Defconfig changed')
    receipts.update(component_installs=len(lock['component_sources']),feeds=len(lock['feeds']),defconfig=sha(PREP/'.config'))
    return receipts


def inner(out):
    os.umask(0o022)
    need(sha(ROOT/'firmware/source-lock.json')==LOCK and
         sha_bytes(git(ROOT,'show',PARENT+':firmware/source-lock.json'))==PARENT_LOCK and
         sha(M/'mt76.ko')==BASE and sha(AREA/'radio-a/mt76.ko')==FIXED,'Unqualified package inputs')
    env={'LC_ALL':'C','HOME':'/tmp','PATH':f'{TC}/bin:{HOST}/bin:/usr/local/bin:/usr/bin:/bin',
         'PYTHONDONTWRITEBYTECODE':'1','SOURCE_DATE_EPOCH':'1793145600'}
    os.environ.update(env)
    stamp=AREA/'radio-a/result.json'
    old=native_kmod(out/'parent',M/'mt76.ko',stamp)
    checked=materialize(json.loads((ROOT/'firmware/source-lock.json').read_bytes()))
    new=native_kmod(out/'selected',AREA/'radio-a/mt76.ko',stamp)
    relation=subprocess.check_output([HOST/'bin/apk','version','--test',old['version'],new['version']],text=True).strip()
    need(relation=='<' and old['version'].endswith('-r2') and new['version'].endswith('-r3') and
         old['depends']==new['depends'] and old['installed']!=new['installed'],'Not an ABI-compatible package upgrade')
    (out/'result.json').write_text(json.dumps(dict(source_lock=LOCK,export=checked,parent=old,selected=new,
            version_order=relation,full_fit=False,board=False),indent=2)+'\n')


def main(label):
    import re
    need(re.fullmatch('[a-z][a-z0-9-]{0,24}',label),'Invalid output label')
    sys.path.insert(0,str(ROOT/'tools'));import npu_successor_replay
    npu_successor_replay.scratch_mount()
    need(shutil.disk_usage('/mnt/d').free>(16<<30) and shutil.disk_usage('/mnt/c').free>(40<<30)+(12<<20),
         'Insufficient reserve for the small APK outputs')
    os.umask(0o077);out=AREA/label;out.mkdir()
    with (out/'run.log').open('xb') as f:
        subprocess.run(['bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--proc','/proc','--dev','/dev',
                        '--size',str(176<<20),'--tmpfs','/tmp','--overlay-src',PREP,'--tmp-overlay',PREP,
                        '--overlay-src',KBUILD,'--tmp-overlay',KBUILD,'--ro-bind',ABI,KBUILD/'.vermagic',
                        '--bind',out,out,'--chdir',ROOT,'/usr/bin/env','-i','HOME=/tmp','LC_ALL=C','PATH=/usr/bin:/bin',
                        'PYTHONPATH='+':'.join(str(ROOT/p) for p in ('tools','tests','tests/npu','.local/npu-reset/python-lib')),
                        '/usr/bin/python3','-B',__file__,'--inner',out],check=True,stdout=f,stderr=subprocess.STDOUT)
    print((out/'result.json').read_text())


if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='--inner':inner(Path(sys.argv[2]))
    else:main(sys.argv[1])
