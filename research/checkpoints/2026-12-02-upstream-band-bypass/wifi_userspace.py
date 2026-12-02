"""Build selected external radio userspace with real OpenWrt rules in an empty target staging area."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

from elftools.elf.elffile import ELFFile
import link_radio as r
import apk_stage as apk
from link_radio import digest, get, path_under, read_pinned, require, save

SOURCES={
    'iw-6.17.tar.xz':'7d182e498289ab39b257da6780d562e415377107f50358ee5b55b8cfe40b1e33',
    'libnl-tiny-2025.12.02~40493a65.tar.zst':'b45c72c26961fa6eafc14f73693c2fe463912c4cb0488ccea232d61b425c60d5',
    'wireless-regdb-2026.09.03.tar.xz':'b22e0901227b820cd1c280abe681a15b773a5103a5e10dc442e94ebb34cbf58d'}
RECIPES=(('wireless-regdb','package/firmware/wireless-regdb',''),('libgcc','package/libs/toolchain',''),
         ('libc','package/libs/toolchain',''),('libnl-tiny','package/libs/libnl-tiny',''),('iw','package/network/utils/iw','tiny'))


def metadata(archive):
    _,host=apk.tools_for_build()
    return json.loads(subprocess.check_output([host/'bin/apk','--no-network','adbdump','--format','json',archive]))


def target_elf(p):
    with p.open('rb') as f:
        elf=ELFFile(f)
        require(elf['e_machine']=='EM_AARCH64' and elf.elfclass==64 and elf.little_endian,'Expected target ELF')
        dynamic,=(s for s in elf.iter_segments() if s['p_type']=='PT_DYNAMIC')
        require(not list(dynamic.iter_tags('DT_RPATH')) and not list(dynamic.iter_tags('DT_RUNPATH')),
                'Unexpected run path needs separate native normalization')
        return dict(needed=sorted(t.needed for t in dynamic.iter_tags('DT_NEEDED')),
                    soname=[t.soname for t in dynamic.iter_tags('DT_SONAME')])


def archive_readback(doc,dst):
    links={'lib/ld-musl-aarch64.so.1':'libc.so','usr/bin/ldd':'../../lib/libc.so'}
    actual={}
    for folder in doc['paths']:
        require(folder['acl']==dict(mode=0o755,user='root',group='root'),'Wrong package directory permissions')
        for f in folder.get('files',[]):
            n=(Path(folder.get('name',''))/f['name']).as_posix();p=dst/n;acl=f['acl']
            require(n not in actual and acl['user']==acl['group']=='root','Duplicate payload or wrong ownership')
            if 'target' in f:
                require(n in links and acl['mode']==0o777 and f['target']==(bytes.fromhex('00a0')+links[n].encode()).hex()
                        and p.is_symlink() and os.readlink(p)==links[n] and p.resolve(strict=True).is_relative_to(dst),
                        'Unexpected library link: '+n)
                actual[n]={'link':links[n]}
            else:
                p=path_under(dst,n)
                require(acl['mode'] in (0o644,0o755) and p.stat().st_mode&0o777==acl['mode'] and digest(p)==f['hash'],
                        'Extracted package contents or permissions differ: '+n)
                actual[n]=dict(sha256=f['hash'],mode=acl['mode'])
    require(set(actual)=={p.relative_to(dst).as_posix() for p in dst.rglob('*') if p.is_symlink() or not p.is_dir()},
            'Extracted file roster differs')
    return actual


def build(name):
    e,_=read_pinned(r.HERE/'EVIDENCE.json',r.AUDIT)
    lock,_=read_pinned(r.ROOT/'firmware/source-lock.json',e['source']['hashes']['firmware/source-lock.json'])
    b=apk.selected_build(r.ROOT);stage=get(r.link.SCRATCH,r.STAGE)
    require(digest(b/'.config')==e['source']['hashes']['firmware/build.config'],'Wrong selected firmware config')
    cfg=set((b/'.config').read_text().splitlines())
    require(all('CONFIG_PACKAGE_'+n+'=y' in cfg for n in ('wireless-regdb','libc','libgcc','libnl-tiny','iw')),
            'Package not selected by the board')
    d=apk.new_work(stage,name);(d/'dl').mkdir();(d/'stage/stamp').mkdir()
    for n,pin in SOURCES.items():
        source=path_under(stage/'selected-userspace-dl',n)
        require(digest(source)==pin,'Wrong public source archive: '+n)
        shutil.copyfile(source,d/'dl'/n)
        require(digest(d/'dl'/n)==pin,'Copied source differs')
    tc,host=apk.tools_for_build();state={}
    for pkg,rel,variant in RECIPES:
        recipe=path_under(b,rel+'/Makefile');tree=e['verified_exports'][0]['tracked_patched_tree']
        require(subprocess.check_output(['git','-C',b,'show',tree+':'+rel+'/Makefile'])==recipe.read_bytes(),
                'Package Makefile differs from the reviewed export')
        args=['/usr/bin/make','-r','-j1','--no-print-directory','-C',str(b/rel),'-f','Makefile','-f',str(apk.HERE/'package.mk'),
              '-f',str(r.HERE/'userspace.mk'),'TOPDIR='+str(b),'BUILD_DIR='+str(d/'build'),'STAGING_DIR_HOST='+str(host),
              'STAGING_DIR_HOSTPKG='+str(tc.parent/'hostpkg'),'TOOLCHAIN_DIR='+str(tc),
              'TARGET_CROSS=aarch64-openwrt-linux-musl-','TOOLCHAIN_ROOT_DIR='+str(tc),'TOOLCHAIN_BIN_DIRS='+str(tc/'bin'),
              'STAGING_DIR='+str(d/'stage'),
              'STAGING_DIR_ROOT='+str(d/'root'),'PKG_INFO_DIR='+str(d/'stage/pkginfo'),'OUTPUT_DIR='+str(d/'out'),
              'PACKAGE_DIR='+str(d/'out/packages'),'DL_DIR='+str(d/'dl'),'DL_VERIFIED_DIR=/tmp/w1700k-dl-check',
              'PKG_JOBS=-j1','NPU_PACKAGE='+pkg,'BUILD_VARIANT='+variant]
        layout=apk.run_make(b,d,args+['w1700k-user-layout'],'layout-'+pkg)
        line,=(s for s in layout.splitlines() if s.startswith('w1700k-layout|'))
        _,directory,archive,stamp=line.split('|');directory,archive,stamp=map(Path,(directory,archive,stamp))
        require(directory.is_relative_to(d/'build') and archive.is_relative_to(d/'out') and
                stamp.is_relative_to(directory),'Make would use an unowned output path')
        goals=['npu-package-archive']+(['w1700k-libnl-dev'] if pkg=='libnl-tiny' else [])
        apk.run_make(b,d,args+goals,'build-'+pkg)
        require(path_under(d,stamp).is_file() and path_under(d,directory/'.built_check').is_file(),
                'Package did not run its native build')
        archive=path_under(d,archive);doc=metadata(archive);dst=d/('readback-'+pkg)
        apk.extract(b,d,archive,dst)
        state[pkg]=dict(archive=archive.relative_to(d).as_posix(),sha256=digest(archive),identity=doc['info']['name'],
                        version=doc['info']['version'],depends=doc['info'].get('depends',[]),recipe_sha256=digest(recipe),
                        payload=archive_readback(doc,dst))
        if pkg=='wireless-regdb':
            db=path_under(dst,'lib/firmware/regulatory.db')
            require(digest(db)==digest(path_under(d,directory/'regulatory.db')),'Generated regulatory database differs')
            state[pkg]['database_sha256']=digest(db)
        if pkg in ('libnl-tiny','iw'):
            n='usr/sbin/iw' if pkg=='iw' else 'usr/lib/libnl-tiny.so.1'
            shipped=path_under(dst,n)
            built=path_under(d,directory/'iw') if pkg=='iw' else path_under(d/'stage','usr/lib/libnl-tiny.so.1')
            actual=target_elf(shipped)
            raw=digest(built);copy=d/('normalized-'+pkg)
            shutil.copyfile(built,copy)
            subprocess.run([host/'bin/sstrip','-z',copy],check=True,timeout=45)
            require(actual==target_elf(built) and digest(copy)==digest(shipped) and digest(built)==raw,
                    'Independently stripped file differs from native packager')
            if pkg=='iw':require('libnl-tiny.so.1' in actual['needed'],'iw was not linked against freshly staged libnl-tiny')
            else:require(actual['soname']==['libnl-tiny.so.1'],'Wrong libnl-tiny shared ABI')
            state[pkg]['elf']=dict(**actual,raw_sha256=raw,packaged_sha256=digest(shipped),sstrip_sha256=digest(host/'bin/sstrip'))
        save(d/('verified-'+pkg+'.json'),state[pkg])
        print('Verified native userspace package:',pkg,state[pkg]['sha256'],flush=True)
    save(d/'result.json',dict(source_lock_sha256=e['source']['hashes']['firmware/source-lock.json'],sources=SOURCES,
                             packages=state,network_settings_applied=False,source_archives_verified=True,
                             package_scripts_executed_on_host=False,world=False,hardware=False))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('name');build(p.parse_args().name)
