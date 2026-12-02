"""Build and read back the selected Wi-Fi scripts APK, including the actual installed source modes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
from tempfile import TemporaryDirectory

import apk_stage as apk
from refresh_inputs import HERE, LOCK, ROOT, current_evidence, digest, path_under, read_pinned, require, save
from repair_prepared_modes import candidate

PKG='package/network/config/wifi-scripts'
BASE=ROOT/'.local/npu-current-package-stage'
LIST='lib/apk/packages/wifi-scripts.list'


def source_set():
    e=current_evidence()
    lock,_=read_pinned(LOCK,e['source_lock_sha256'])
    build=path_under(ROOT,lock['build_directory'],directory=True)
    cfg=(build/'.config').read_text().splitlines()
    require(digest(build/'.config')==e['build_config_sha256'] and 'CONFIG_PACKAGE_wifi-scripts=y' in cfg,'Wrong OpenWrt config')
    dirs=['files']+(['files-ucode'] if 'CONFIG_WIFI_SCRIPTS_UCODE=y' in cfg else [])
    scopes=[PKG+'/'+n for n in dirs]
    tree,=(x['tracked_patched_tree'] for x in e['source_export'] if x['component']=='openwrt')
    rows={}
    for line in subprocess.check_output(['git','-C',build,'ls-tree','-rz',tree,'--',*scopes]).rstrip(b'\0').split(b'\0'):
        meta,n=line.split(b'\t',1);mode,kind,oid=meta.split()
        require(kind==b'blob' and mode in (b'100644',b'100755'),'Unknown Wi-Fi source type')
        rows[n.decode()]=(int(mode,8)&0o777,'git',oid.decode())
    local=set()
    for row in lock['openwrt']['changed_files']:
        if any(row['path'].startswith(s+'/') for s in scopes):
            rows[row['path']]=(int(row['mode'],8),'sha256',row['sha256']);local.add(row['path'])
    roster,plan={},[]
    for scope in scopes:
        start=path_under(build,scope,directory=True)
        seen=set()
        for p in [start,*sorted(start.rglob('*'))]:
            require(not p.is_symlink(),'Unexpected Wi-Fi source symlink')
            n=p.relative_to(build).as_posix()
            if p.is_dir():
                item=candidate(p,build,0o755)
            else:
                require(n in rows,'Unlisted Wi-Fi input: '+n)
                mode,kind,pin=rows[n]
                raw=p.read_bytes();sha=hashlib.sha256(raw).hexdigest()
                require((sha if kind=='sha256' else hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())==pin,
                        'Wi-Fi input bytes differ: '+n)
                item=candidate(p,build,mode,sha)
                seen.add(n)
                roster[p.relative_to(start).as_posix()]=dict(source=n,sha256=sha,mode=mode,project_change=n in local)
            if item:plan.append(item)
        require(seen=={n for n in rows if n.startswith(scope+'/')},'Missing selected Wi-Fi source')
    if 'CONFIG_WIFI_SCRIPTS_WPS_BUTTON_DISABLED=y' in cfg:
        roster.pop('etc/rc.button/wps')
    recipe=path_under(build,PKG+'/Makefile')
    blob=subprocess.check_output(['git','-C',build,'show',tree+':'+PKG+'/Makefile'])
    require(recipe.read_bytes()==blob,'Unexpected Wi-Fi package install recipe')
    return build,roster,plan,digest(recipe)


def normalize(plan):
    for p,st,target in plan:
        fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
        try:
            cur=os.fstat(fd)
            require((cur.st_dev,cur.st_ino,cur.st_mode,cur.st_uid,cur.st_gid,cur.st_ctime_ns)==
                    (st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid,st.st_ctime_ns) and
                    stat.S_IMODE(cur.st_mode)^target==0o020,'Materialized input changed during audit')
            os.fchmod(fd,target)
        finally:os.close(fd)


def metadata(archive):
    _,host=apk.tools_for_build()
    return json.loads(subprocess.check_output([host/'bin/apk','--no-network','adbdump','--format','json',archive]))


def contents(doc,roster):
    info=doc['info']
    require(info['name']=='wifi-scripts' and info['arch']=='noarch' and 'netifd' in info['depends'] and
            'ucode-mod-nl80211' in info['depends'],'Unexpected Wi-Fi package')
    wanted=set(roster)|{LIST}
    allowed_dirs={''}|{str(p) for f in wanted for p in Path(f).parents if p!=Path('.')}
    dirs,files,wrong=set(),set(),[]
    for row in doc['paths']:
        d=row.get('name','')
        require(d in allowed_dirs and d not in dirs,'Unexpected or duplicate Wi-Fi package directory')
        dirs.add(d)
        if row['acl']!=dict(mode=0o755,user='root',group='root'):wrong.append(d or '/')
        for item in row.get('files',[]):
            name=item['name']
            require(Path(name).name==name and 'target' not in item,'Unexpected Wi-Fi package link')
            n=(Path(d)/name).as_posix()
            require(n in wanted and n not in files,'Unexpected or duplicate Wi-Fi payload: '+n)
            files.add(n);mode=0o644 if n==LIST else roster[n]['mode']
            if item['acl']!=dict(mode=mode,user='root',group='root'):wrong.append(n)
            if n!=LIST:require(item['hash']==roster[n]['sha256'],'Wrong Wi-Fi payload: '+n)
    require(dirs==allowed_dirs and files==wanted,'Incomplete Wi-Fi package contents')
    return sorted(wrong)


def readback(build,work,archive,roster):
    doc=metadata(archive)
    require(not contents(doc,roster),'Unexpected recorded Wi-Fi modes')
    dst=work/'extracted-wifi'
    apk.extract(build,work,archive,dst)
    entries=[p for p in dst.rglob('*') if not p.is_dir()]
    require({p.relative_to(dst).as_posix() for p in entries}==set(roster)|{LIST},'Extracted Wi-Fi roster differs')
    for n,row in roster.items():
        p=path_under(dst,n)
        require(digest(p)==row['sha256'] and stat.S_IMODE(p.stat().st_mode)==row['mode'],'Wrong extracted Wi-Fi input: '+n)
    return dict(version=doc['info']['version'],dependencies=doc['info']['depends'],files=len(roster),
                project_paths={n:r['sha256'] for n,r in roster.items() if r['project_change']},recorded_owners_verified=True)


def native(build,d):
    tc,host=apk.tools_for_build()
    argv=['/usr/bin/make','-r','-j1','--no-print-directory','-C',str(build/PKG),'-f','Makefile','-f',str(HERE/'package.mk'),
          'TOPDIR='+str(build),'PKG_BUILD_DIR='+str(d/'pkg'),'BUILD_DIR='+str(d/'build'),'STAGING_DIR_HOST='+str(host),
          'STAGING_DIR_HOSTPKG='+str(tc.parent/'hostpkg'),'TOOLCHAIN_DIR='+str(tc),'STAGING_DIR='+str(d/'stage'),
          'STAGING_DIR_ROOT='+str(d/'root'),'OUTPUT_DIR='+str(d/'out'),'PACKAGE_DIR='+str(d/'out/packages'),
          'PKG_INFO_DIR='+str(d/'stage/pkginfo'),'NPU_PACKAGE=wifi-scripts','npu-package-archive']
    apk.run_make(build,d,argv,'wifi-native')
    archive,=(d/'out').rglob('wifi-scripts-*.apk')
    require((d/'pkg/.built').is_file() and (d/'pkg/.built_check').is_file(),'Native package did not build')
    return archive


def verify(name,pin,work):
    build,roster,plan,recipe=source_set()
    require(not plan,'Checkout mode drift')
    run=path_under(BASE,name,directory=True);doc,_=read_pinned(path_under(run,'result.json'),pin)
    archive=path_under(run,doc['archive'])
    require(doc['source_lock_sha256']==digest(LOCK) and doc['recipe_sha256']==recipe and doc['archive_sha256']==digest(archive),
            'Wi-Fi package receipt drift')
    result=readback(build,work,archive,roster)
    require(result==doc['payload'],'Wi-Fi readback differs')
    return dict(receipt_sha256=pin,archive_sha256=digest(archive),**result)


def main(args):
    build,roster,plan,recipe=source_set()
    if args.verify:
        with TemporaryDirectory(dir=BASE) as tmp:print(json.dumps(verify(args.name,args.verify,Path(tmp))))
        return
    d=apk.new_work(BASE,args.name)
    original=None
    if args.normalize:
        neg=path_under(BASE,'sync-9fdf-wifi-acl-a/out/packages/aarch64_cortex-a53/base/wifi-scripts-1.0-r5.apk')
        require(digest(neg)=='bd7b9763eb3113cb1a3f5b9a172fad8056ec3143f8e345367ae275a2e6375d15','Wrong original control')
        original=contents(metadata(neg),roster)
        require(plan and 'sbin/wifi' in original,'Missing real negative control')
        normalize(plan)
        require(not source_set()[2],'Generated Wi-Fi modes still differ')
    else:
        require(not plan,'Fix checked-out modes before packaging')
    archive=native(build,d)
    result=readback(build,d,archive,roster)
    save(d/'result.json',dict(source_lock_sha256=digest(LOCK),recipe_sha256=recipe,archive=archive.relative_to(d).as_posix(),
         archive_sha256=digest(archive),payload=result,original_bad_modes=original,normalized_generated_inputs=len(plan),image=False,hardware=False))
    print('Checked native Wi-Fi APK:',digest(d/'result.json'),digest(archive),result['files'])


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--name',required=True)
    opts=p.add_mutually_exclusive_group()
    opts.add_argument('--normalize',action='store_true')
    opts.add_argument('--verify')
    main(p.parse_args())
