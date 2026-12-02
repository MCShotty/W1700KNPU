"""Recompute the upstream range, patch exports, selected config, feed delta and merged topic diffs."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

ROOT=Path(__file__).resolve().parents[3]
PARENT='5ded27d35ee3e875de3ae5e39eb39a506c9f1997'
OLD='82d3f92908d43e7b50340d561bcb89c359950e3ac0c7e35d3ff9574f6d42ef35'
OFFICIAL='a825b1c559c02f144c2b914d5a55d6e87b9f91a0'
CARRIER='2cca8e91438df69605814aafce128469f877afd3'
FEEDS={'luci':'69a3d3c2c84350d505d427bae91d8d94c44353c8','packages':'b8aaef49a306783d6c5b96e7fdb19338ad53695a'}
PATHS={'openwrt':['target/linux/airoha/dts/an7583.dtsi',
       'target/linux/airoha/patches-6.18/250-00-v7.4-ASoC-mediatek-common-permit-to-provide-dedicated-regm.patch'],
       'luci':['applications/luci-app-travelmate/Makefile',
               'applications/luci-app-travelmate/htdocs/luci-static/resources/view/travelmate/stations.js'],
       'packages':['libs/libowfat/Makefile','net/wifidog/Makefile']}
MERGES=['eb31bae8e3f687255adc9807b9ab416f64c1de0f','87a8a2eab65f25d25f0dfe9cbae9b6e3694565c2']
sha=lambda data:hashlib.sha256(data).hexdigest()


def need(ok,msg):
    if not ok:raise ValueError(msg)


def git(repo,*args,index=None,data=None):
    env=dict(os.environ)
    if index:env['GIT_INDEX_FILE']=str(index)
    return subprocess.run(['git','-C',repo,*args],input=data,stdout=subprocess.PIPE,check=True,env=env).stdout


def tree(repo,rev,patch):
    with TemporaryDirectory() as temp:
        index=Path(temp)/'index'
        git(repo,'read-tree',rev,index=index)
        git(repo,'apply','--cached','--check','-',index=index,data=patch)
        git(repo,'apply','--cached','-',index=index,data=patch)
        return git(repo,'write-tree',index=index).decode().strip()


def paths(repo,old,new):
    return git(repo,'diff','--no-renames','--name-only',old,new).decode().splitlines()


def compare(carrier,feeds):
    lockfile='firmware/source-lock.json'
    before=git(ROOT,'show',PARENT+':'+lockfile)
    need(sha(before)==OLD,'Wrong previous lock')
    old=json.loads(before);new=json.loads((ROOT/lockfile).read_bytes());expected=copy.deepcopy(old)
    expected.update(build_directory='.build/openwrt-ubi2-20261203-2cca',official_openwrt_base=OFFICIAL,
                    official_openwrt_integrated=OFFICIAL,snapshot='ubi2-20261203-2cca8e91-checked-npu',
                    last_published_ubi2_release='ubi2_2026.12.02_r38718-5f46dfd279')
    expected['openwrt'].update(base=CARRIER,local_head=CARRIER)
    expected['luci'].update(base=FEEDS['luci'],local_head=FEEDS['luci'])
    for key,pin in FEEDS.items():expected['feeds'][key]['commit']=pin
    official0=old['official_openwrt_base'];carrier0=old['openwrt']['base']
    for a,b,want in [(carrier0,CARRIER,official0),(OFFICIAL,CARRIER,OFFICIAL),(official0,OFFICIAL,official0)]:
        need(git(carrier,'merge-base',a,b).decode().strip()==want,'Unexpected shared ancestry')
    delta=int(git(carrier,'rev-list','--count',official0+'..'+CARRIER))-int(git(carrier,'rev-list','--count',official0+'..'+carrier0))
    ran=git(carrier,'range-diff','--no-color',official0+'..'+carrier0,OFFICIAL+'..'+CARRIER).decode().splitlines()
    need(delta==2 and len(ran)==32 and sum(' = ' in l for l in ran)==31 and
         re.match(r'\s*-:\s+-+ >\s+1:\s+facf891',ran[0]),'The carrier patch series changed unexpectedly')
    label=f'r{38717+delta}-merged-{CARRIER[:10]}'
    row,=(r for r in expected['openwrt']['changed_files'] if r['path']=='version')
    row['sha256']=sha((label+'\n').encode())
    need(new==expected and (ROOT/'firmware/overlay/openwrt/version').read_text()==label+'\n','Unreviewed lock change')
    config=(ROOT/'firmware/build.config').read_bytes()
    cf0=git(ROOT,'show',PARENT+':firmware/build.config')
    need(cf0.count(b'r38717-merged-ff3d7f0d5d')==1 and config==cf0.replace(b'r38717-merged-ff3d7f0d5d',label.encode()),
         'Board selections changed')
    build=ROOT/new['build_directory']
    need((build/'.config').read_bytes()==config,'OpenWrt defconfig differs')
    for name,record in new['feeds'].items():
        need(git(build/'feeds'/name,'rev-parse','HEAD').decode().strip()==record['commit'],'Wrong feed '+name)
    need(git(build,'rev-parse','HEAD').decode().strip()==CARRIER,'Wrong active checkout')
    need(paths(carrier,official0,OFFICIAL)==PATHS['openwrt'][:1],'Extra official changes')
    exports={}
    for name,repo,a,b in [('openwrt',carrier,carrier0,CARRIER)]+[
            (k,feeds/(k+'.git'),old['feeds'][k]['commit'],v) for k,v in FEEDS.items()]:
        need(paths(repo,a,b)==PATHS[name],'Unexpected changed paths: '+name)
        row=dict(old=a,new=b,paths=PATHS[name])
        if name!='openwrt':
            need(git(repo,'merge-base',a,b).decode().strip()==a,'Diverged '+name)
        if name in ('openwrt','luci'):
            p='firmware/patches/'+name+'.patch';patch=(ROOT/p).read_bytes()
            need(patch==git(ROOT,'show',PARENT+':'+p),'Local patch changed: '+p)
            t0,t1=tree(repo,a,patch),tree(repo,b,patch)
            def raw(x,y):return git(repo,'diff','--no-renames','--no-abbrev','--raw',x,y)
            need(raw(a,b)==raw(t0,t1),'Upstream changes were masked by local patches')
            rows=new[name]['changed_files'];work=build if name=='openwrt' else build/'feeds/luci'
            need(not set(PATHS[name]).intersection(r['path'] for r in rows),'An overlay shadows an upstream path')
            for r in rows:
                f=work/r['path']
                need(not f.is_symlink() and sha(f.read_bytes())==r['sha256'] and
                     f.stat().st_mode&0o777==int(r['mode'],8),'Export mismatch: '+r['path'])
            row.update(patch_sha256=sha(patch),trees=[t0,t1],pins_verified=len(rows))
        exports[name]=row
    for part in new['component_sources']:
        checkout={'openwrt':build,'luci':build/'feeds/luci'}[part['tree']]
        src,dst=ROOT/part['source'],checkout/part['destination']
        need(src.resolve(strict=True).is_relative_to((ROOT/'firmware/npu').resolve()) and
             dst.resolve(strict=True).is_relative_to(checkout.resolve()) and not dst.is_symlink() and
             src.read_bytes()==dst.read_bytes() and sha(dst.read_bytes())==part['sha256'] and
             dst.stat().st_mode&0o777==int(part['mode'],8),'Firmware component mismatch: '+part['source'])
    disabled=['libowfat','wifidog','wifidog-tls','luci-app-travelmate','travelmate']
    need(all(('CONFIG_PACKAGE_'+v+'=y').encode() not in config.splitlines() and
             ('CONFIG_PACKAGE_'+v+'=m').encode() not in config.splitlines() for v in disabled),'Changed feed package selected')
    prs=[]
    for merge in MERGES:
        first,head=git(ROOT,'show','-s','--format=%P',merge).decode().split()
        git(ROOT,'merge-base','--is-ancestor',merge,'HEAD')
        git(ROOT,'merge-base','--is-ancestor',head,'HEAD')
        base=git(ROOT,'merge-base',first,head).decode().strip()
        def diff(x,y):return git(ROOT,'diff','--no-ext-diff','--no-renames','--binary',x,y)
        need(diff(base,head)==diff(first,merge) and not git(ROOT,'rev-list','HEAD..'+head),'Topic patch not fully merged')
        prs.append(dict(head=head,merge=merge,identical_binary_diff_sha256=sha(diff(first,merge)),
                        changed_paths=len(paths(ROOT,first,merge)),incoming_commits=0))
    return dict(parent=PARENT,lock_sha256=sha((ROOT/lockfile).read_bytes()),official=OFFICIAL,carrier=CARRIER,
                version=label,unchanged_carrier_patches=31,added_carrier_commit='facf891d729e709ed42852c791f0ad942e91c4d0',
                exports=exports,config_sha256=sha(config),disabled_feed_packages=disabled,prs=prs,
                checked_firmware_components=len(new['component_sources']),built_new_image=False,hardware=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('carrier_git',type=Path);p.add_argument('feed_history',type=Path)
    args=p.parse_args();print(json.dumps(compare(args.carrier_git,args.feed_history),indent=2))
