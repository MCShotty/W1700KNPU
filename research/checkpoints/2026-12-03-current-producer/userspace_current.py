"""Build iw, the regulatory DB and their libraries from current recipes and solve real APKs offline."""
import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess

import fresh_pair
import hostapd_support as common
import producer_env as p

user=common.user
apk=common.apk
PRIOR='f14004ee3df586670137536f256d0710842bb8ab6262eb5c6467f06e4f23b465'
EXTRA={'hostapd-common':('hostapd-support-b','1b6c0cb287c0fba6fc15467ab3a7c46d296e5098bd37709fb58a06bf26aaabef'),
       apk.FIRMWARE:('checked-firmware-apk-b','bec1e111ef41e3393f6b49ce80ba4938cfcf7f114e8e7390a98f22288a2566d9')}


def solve(build,work,host,archives,wanted):
    root=work/'simulated-root';root.mkdir();tool=host/'bin/apk'
    base=['--root',root,'--arch','aarch64_cortex-a53','--repositories-file','/dev/null']
    add=['add','--no-scripts','--no-commit-hooks']
    def call(*args,good=True):
        r=apk.sandbox(build,work,[tool,'--no-network','--allow-untrusted',*args]);out=r.stdout.decode()
        p.require((r.returncode==0)==good,'Unexpected solver status: '+out[-600:]);return out
    call(*base,*add,'--initdb','--usermode');omissions={'libnl-tiny':'libnl-tiny','libgcc':'libgcc1'}
    for omit in (None,*omissions):
        idx=work/((omit or 'all')+'.adb')
        call('mkndx','-o',idx,*(v for k,v in archives.items() if k!=omit))
        res=call(*base,'--repository',idx,*add,'--simulate','iw','wireless-regdb',*EXTRA,good=omit is None)
        if omit:p.require(omissions[omit]+' (no such package)' in res,'Unrelated dependency failure: '+res)
        else:
            rows=re.findall(r'^\(\d+/\d+\) Installing (\S+) \(([^)]+)\)$',res,flags=re.M)
            p.require(len(rows)==len(wanted) and dict(rows)==wanted,'Wrong offline dependency closure')
    p.require(not call(*base,'info').strip(),'A simulated package was installed')
    return sorted(wanted),list(omissions)


def run(name):
    stage=p.directory(p.SCRATCH,'dec03-2cca-audit')
    with common.small_lock(stage):
        budget=fresh_pair.budget('wifi-userspace')
        _,build,_,_,_,_=p.sources();audit,_=p.read_pinned(p.AUDIT,p.AUDIT_PIN);tree=audit['source']['exports']['openwrt']['trees'][1]
        parent=p.directory(p.SCRATCH,'rebase-ff3d-20261202');old,_=p.read_pinned(p.path_under(parent,'selected-userspace-d/result.json'),PRIOR)
        cfg=set((build/'.config').read_text().splitlines())
        p.require(old['sources']==user.SOURCES and all('CONFIG_PACKAGE_'+k+'=y' in cfg for k,_,_ in user.RECIPES),'Wrong package selection')
        d=apk.new_work(stage,name);p.save(d/'admission.json',budget);(d/'dl').mkdir();(d/'stage/stamp').mkdir()
        for n,pin in user.SOURCES.items():
            origin=p.path_under(parent,'selected-userspace-dl/'+n);p.require(p.digest(origin)==pin,'Wrong public source')
            shutil.copyfile(origin,d/'dl'/n);p.require(p.digest(d/'dl'/n)==pin,'Copy drift')
        tc,host=apk.tools_for_build();state={};archives={};wanted={}
        for pkg,rel,variant in user.RECIPES:
            recipe=p.path_under(build,rel+'/Makefile')
            p.require(recipe.read_bytes()==subprocess.check_output(['git','-C',build,'show',tree+':'+rel+'/Makefile']) and
                      p.digest(recipe)==old['packages'][pkg]['recipe_sha256'],'Unexpected recipe: '+pkg)
            args=['/usr/bin/make','-r','-j1','--no-print-directory','-C',str(build/rel),'-f','Makefile','-f',str(apk.HERE/'package.mk'),
                  '-f',str(user.r.HERE/'userspace.mk'),'TOPDIR='+str(build),'BUILD_DIR='+str(d/'build'),'STAGING_DIR_HOST='+str(host),
                  'STAGING_DIR_HOSTPKG='+str(tc.parent/'hostpkg'),'TOOLCHAIN_DIR='+str(tc),'TARGET_CROSS=aarch64-openwrt-linux-musl-',
                  'TOOLCHAIN_ROOT_DIR='+str(tc),'TOOLCHAIN_BIN_DIRS='+str(tc/'bin'),'STAGING_DIR='+str(d/'stage'),
                  'STAGING_DIR_ROOT='+str(d/'root'),'PKG_INFO_DIR='+str(d/'stage/pkginfo'),'OUTPUT_DIR='+str(d/'out'),
                  'PACKAGE_DIR='+str(d/'out/packages'),'DL_DIR='+str(d/'dl'),'DL_VERIFIED_DIR=/tmp/w1700k-dl-check',
                  'PKG_JOBS=-j1','NPU_PACKAGE='+pkg,'BUILD_VARIANT='+variant]
            layout=apk.run_make(build,d,args+['w1700k-user-layout'],'layout-'+pkg)
            line,=(l for l in layout.splitlines() if l.startswith('w1700k-layout|'))
            obj,ar,stamp=map(Path,line.split('|')[1:])
            p.require(obj.is_relative_to(d/'build') and ar.is_relative_to(d/'out') and stamp.is_relative_to(obj),'Unowned output')
            apk.run_make(build,d,args+['npu-package-archive']+(['w1700k-libnl-dev'] if pkg=='libnl-tiny' else []),'build-'+pkg)
            p.require(p.path_under(d,stamp).is_file() and p.path_under(obj,'.built_check').is_file(),'Missing native build evidence')
            ar=p.path_under(d,ar);doc=user.metadata(ar);dst=d/('readback-'+pkg);apk.extract(build,d,ar,dst)
            before=old['packages'][pkg];payload=user.archive_readback(doc,dst)
            p.require(p.digest(ar)==before['sha256'] and payload==before['payload'] and doc['info']['name']==before['identity'] and
                      doc['info']['version']==before['version'],'Changed package contents or archive: '+pkg)
            state[pkg]=dict(archive=ar.relative_to(d).as_posix(),sha256=p.digest(ar),identity=doc['info']['name'],version=doc['info']['version'],
                            depends=doc['info'].get('depends',[]),recipe_sha256=p.digest(recipe),full_archive_identical=True)
            if pkg in ('iw','libnl-tiny'):
                built=p.path_under(obj,'iw') if pkg=='iw' else p.path_under(d/'stage','usr/lib/libnl-tiny.so.1')
                shipped=p.path_under(dst,'usr/sbin/iw' if pkg=='iw' else 'usr/lib/libnl-tiny.so.1')
                copy=d/('normalized-'+pkg);shutil.copyfile(built,copy);subprocess.run([host/'bin/sstrip','-z',copy],check=True,timeout=40)
                elf=user.target_elf(shipped)
                p.require(elf==user.target_elf(built) and p.digest(copy)==p.digest(shipped) and
                          (('libnl-tiny.so.1' in elf['needed']) if pkg=='iw' else elf['soname']==['libnl-tiny.so.1']),
                          'New target ELF strip/link differs')
                state[pkg]['elf']=dict(**elf,raw_sha256=p.digest(built),packaged_sha256=p.digest(shipped))
            if pkg=='wireless-regdb':
                db=p.path_under(dst,'lib/firmware/regulatory.db')
                p.require(p.digest(db)==p.digest(p.path_under(obj,'regulatory.db'))==before['database_sha256'],'Wrong regulatory DB')
                state[pkg]['db_sha256']=p.digest(db)
            archives[pkg]=ar;wanted[doc['info']['name']]=doc['info']['version']
        for pkg,(run,pin) in EXTRA.items():
            folder=p.directory(stage,run);record,_=p.read_pinned(folder/'result.json',pin)
            ar,=(folder/'out').rglob('*.apk');info=user.metadata(ar)['info']
            p.require(record['source_lock_sha256']==p.LOCK_PIN and info['name']==pkg and p.digest(ar)==record['apk_sha256'],
                      'Wrong companion archive')
            archives[pkg]=ar;wanted[pkg]=info['version']
        selected,denied=solve(build,d,host,archives,wanted)
        p.require(p.digest(p.LOCK)==p.LOCK_PIN and all(p.digest(archives[n])==row['sha256'] for n,row in state.items()),'Input drift')
        p.save(d/'result.json',dict(source_lock_sha256=p.LOCK_PIN,sources=user.SOURCES,packages=state,predecessor_receipt_sha256=PRIOR,
               solved=selected,rejected_missing=denied,packages_installed=False,network_settings_applied=False,world=False,hardware=False))
        print('Verified native Wi-Fi userspace:',p.digest(d/'result.json'),flush=True)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('name');run(cli.parse_args().name)
