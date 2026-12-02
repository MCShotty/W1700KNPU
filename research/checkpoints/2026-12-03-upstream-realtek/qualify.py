"""Verify the r38721 source, both project overlays, selected feed changes, and original topic merge diffs."""
import argparse
import copy
import json
from pathlib import Path
import re
import subprocess
import sys

from adblock_check import check as adblock

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(HERE.parent/'2026-12-03-upstream-mdio'))
from verify_sync import MERGES, git, need, paths, sha, tree

BASE='ed0a8212b46476c23e5e6c9931ab5944fb302919'
OLD_LOCK='bef7735e889e68d0da10e551ebd9cc58cdfabe02644bf615c3d65617591e1f71'
OFF='8f4c921a7a322563a63dc4b140a2159aadff5bab'
CARRIER='e5a5b349ede66094990e7518f35c34cc86e1cad0'
FEEDS={'luci':'a04e0786ce180ac13465015ab6e5a58b416bf4d3','packages':'0173baa15f9e3c38170590dd6a6ce15d25da8926'}
REALTEK=['target/linux/realtek/files-6.18/drivers/net/dsa/rtl_otto/otto_pie.c',
         'target/linux/realtek/files-6.18/drivers/net/pcs/pcs-rtl-otto.c']
SCOPES=['target/linux/airoha','package/kernel/mt76','package/kernel/mac80211','package/network/services/hostapd',
        'package/network/config/wifi-scripts','package/firmware/linux-firmware']


def verify(history):
    f='firmware/source-lock.json'
    prev=git(ROOT,'show',BASE+':'+f);need(sha(prev)==OLD_LOCK,'Wrong source predecessor')
    old=json.loads(prev);expected=copy.deepcopy(old);lock=json.loads((ROOT/f).read_bytes())
    car=history/'carrier.git';o=old['official_openwrt_base'];c=old['openwrt']['base']
    need(git(car,'merge-base',CARRIER,OFF).decode().strip()==OFF and git(car,'merge-base',c,CARRIER).decode().strip()==o,'Wrong parentage')
    change=git(car,'range-diff','--no-color',o+'..'+c,OFF+'..'+CARRIER).decode().splitlines()
    need(len(change)==32 and all(' = ' in line for line in change) and paths(car,o,OFF)==paths(car,c,CARRIER)==REALTEK,'Unexpected carrier delta')
    delta=int(git(car,'rev-list','--count',o+'..'+CARRIER))-int(git(car,'rev-list','--count',o+'..'+c))
    prior_label=git(ROOT,'show',BASE+':firmware/overlay/openwrt/version').decode().strip()
    version='r'+str(int(prior_label.split('-')[0][1:])+delta)+'-merged-'+CARRIER[:10]
    need(delta==2 and (ROOT/'firmware/overlay/openwrt/version').read_text()==version+'\n','Wrong release identifier')
    expected.update(build_directory='.build/openwrt-ubi2-20261203-e5a5',snapshot='ubi2-20261203-e5a5b349-checked-npu',
                    official_openwrt_base=OFF,official_openwrt_integrated=OFF)
    expected['openwrt'].update(base=CARRIER,local_head=CARRIER)
    expected['luci'].update(base=FEEDS['luci'],local_head=FEEDS['luci'])
    for n,v in FEEDS.items():expected['feeds'][n]['commit']=v
    vrow,=(r for r in expected['openwrt']['changed_files'] if r['path']=='version')
    vrow['sha256']=sha((version+'\n').encode());need(lock==expected,'Unexpected source lock change')
    build=ROOT/lock['build_directory'];config=(build/'.config').read_bytes()
    orig=git(ROOT,'show',BASE+':firmware/build.config')
    need(orig.count(prior_label.encode())==1 and orig.replace(prior_label.encode(),version.encode())==config==
         (ROOT/'firmware/build.config').read_bytes(),'Resolved board selections differ')
    cfg=set(config.decode().splitlines())
    need(all('CONFIG_'+n+'=y' in cfg for n in ('TARGET_airoha','TARGET_airoha_an7581_DEVICE_gemtek_w1700k-ubi',
         'PACKAGE_luci-base','PACKAGE_adblock','PACKAGE_luci-app-adblock')) and
         all('CONFIG_PACKAGE_'+p+v not in cfg for p in ('banip','luci-app-banip','luci-app-olsr','luci-app-olsr-viz','luci-app-unbound','luci-plugin-auth-example')
             for v in ('=y','=m')),'Wrong affected-package selection')
    need(git(build,'rev-parse','HEAD').decode().strip()==CARRIER and all(git(build/'feeds'/n,'rev-parse','HEAD').decode().strip()==r['commit']
         for n,r in lock['feeds'].items()),'Wrong prepared source or feed')
    evidence={};js=set()
    for n,repo,left,right,work in [('openwrt',car,c,CARRIER,build),*[(n,history/(n+'.git'),old['feeds'][n]['commit'],v,
                                        build/'feeds'/n) for n,v in FEEDS.items()]]:
        changed=paths(repo,left,right);row=dict(before=left,after=right,changed=changed)
        if n!='openwrt':need(git(repo,'merge-base',left,right).decode().strip()==left,'Feed did not fast-forward')
        for path in changed:
            need((work/path).read_bytes()==git(repo,'show',right+':'+path),'Upstream change not materialized: '+path)
            if path.endswith('.js'):js.add(work/path)
        if n in ('luci','openwrt'):
            fp='firmware/patches/'+n+'.patch';patch=(ROOT/fp).read_bytes()
            need(patch==git(ROOT,'show',BASE+':'+fp),'Project patch drift')
            left_tree,right_tree=(tree(repo,rev,patch) for rev in (left,right))
            raw=lambda a,b:git(repo,'diff','--no-renames','--no-abbrev','--raw',a,b)
            need(raw(left,right)==raw(left_tree,right_tree),'Cumulative project patch masked an upstream change')
            entries=lock[n]['changed_files']
            need(not set(changed)&{r['path'] for r in entries},'Project overlay overrides a changed upstream path')
            for r in entries:
                path=work/r['path']
                need(not path.is_symlink() and sha(path.read_bytes())==r['sha256'] and
                     path.stat().st_mode&0o777==int(r['mode'],8),'Wrong export: '+r['path'])
                if path.suffix=='.js':js.add(path)
            row.update(patch_sha256=sha(patch),export_paths=len(entries),patched_tree=right_tree)
        evidence[n]=row
    for r in lock['component_sources']:
        src=ROOT/r['source'];dst=(build if r['tree']=='openwrt' else build/'feeds/luci')/r['destination']
        need(not dst.is_symlink() and src.read_bytes()==dst.read_bytes() and sha(dst.read_bytes())==r['sha256']
             and dst.stat().st_mode&0o777==int(r['mode'],8),'Different installed NPU component')
    subtrees={}
    for n in SCOPES:
        a,b=[git(car,'rev-parse',rev+':'+n).decode().strip() for rev in (c,CARRIER)]
        need(a==b,'Board or wireless subtree changed: '+n);subtrees[n]=b
    for file in sorted(js):subprocess.run(['node','--check',file],check=True)
    script=build/'feeds/packages/net/adblock/files/adblock.sh'
    subprocess.run(['/bin/sh','-n',script],check=True)
    for m in (script.parents[1]/'Makefile',build/'feeds/luci/applications/luci-app-adblock/Makefile'):
        need(re.search(r'^PKG_VERSION:=4\.5\.11$',m.read_text(),re.M),'Wrong selected backend or UI version')
    prs=[]
    for merge in MERGES:
        first,tip=git(ROOT,'show','-s','--format=%P',merge).decode().split();base=git(ROOT,'merge-base',first,tip).decode().strip()
        for commit in (merge,tip):git(ROOT,'merge-base','--is-ancestor',commit,'HEAD')
        diff=lambda a,b:git(ROOT,'diff','--no-ext-diff','--no-renames','--binary',a,b)
        need(diff(base,tip)==diff(first,merge) and not git(ROOT,'rev-list','HEAD..'+tip),'Topic not completely merged')
        prs.append(dict(head=tip,merge=merge,changed_files=len(paths(ROOT,first,merge)),diff_sha256=sha(diff(base,tip)),incoming=0))
    return dict(version=version,source_lock_sha256=sha((ROOT/f).read_bytes()),config_sha256=sha(config),official=OFF,carrier=CARRIER,
                carrier_patches_unchanged=len(change),sources=evidence,unchanged_board_subtrees=subtrees,component_sources=len(lock['component_sources']),
                js_syntax=sorted(str(path.relative_to(build)) for path in js),adblock=adblock(script),prs=prs,world=False,hardware=False)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('history',type=Path)
    print(json.dumps(verify(cli.parse_args().history),indent=2))
