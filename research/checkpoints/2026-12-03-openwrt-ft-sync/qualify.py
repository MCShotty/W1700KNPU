"""Check the materialized export, feeds, Wi-Fi revision, and the single effective AFE backport."""
import argparse
from pathlib import Path
import json
import os
import shutil
import subprocess
import tempfile
from sync import AP, AFE, DUP, DIRECT, HOSTAPD, MK, PARENT, ROOT, TIP, git, need, sha, sync


def run(repo, build, kernel):
    merged=sync(repo)
    lock=json.loads((ROOT/'firmware/source-lock.json').read_bytes())
    old=json.loads(git(ROOT,'show',PARENT+':firmware/source-lock.json'))
    need(build.name==Path(lock['build_directory']).name and git(build,'rev-parse','HEAD').decode().strip()==lock['openwrt']['base'],
         'Wrong materialized source')
    latest={k:git(build/'feeds'/k,'rev-parse','HEAD').decode().strip() for k in lock['feeds']}
    need(latest=={k:v['commit'] for k,v in lock['feeds'].items()},'Wrong feed')
    need((ROOT/'firmware/build.config').read_bytes()==(build/'.config').read_bytes(),'defconfig drift')
    for key in ('board','builder_commit','checked_npu_pair','component_sources','feeds','firmware_core','kernel','luci','mt76','wlan_npu'):
        need(lock[key]==old[key],'Unexpected board or NPU delta: '+key)
    verified={}
    for kind,d in [('openwrt',build),('luci',build/'feeds/luci')]:
        for row in lock[kind]['changed_files']:
            f=d/row['path']
            need(not f.is_symlink() and sha(f.read_bytes())==row['sha256'] and
                 f.stat().st_mode&0o777==int(row['mode'],8),'Wrong export: '+str(f))
        verified[kind]=len(lock[kind]['changed_files'])
    for r in lock['component_sources']:
        need((ROOT/r['source']).read_bytes()==(build/r['destination']).read_bytes(),'NPU source differs: '+r['destination'])
    for p in DIRECT|{AFE}:
        need(git(repo,'show',TIP+':'+p)==(build/p).read_bytes(),'Upstream path differs '+p)
    need(not os.path.lexists(build/DUP) and len(list((build/AFE).parent.glob('250-00*')))==1,'Duplicate audio patch')
    paths=('sound/soc/mediatek/common/mtk-afe-fe-dai.c','sound/soc/mediatek/common/mtk-base-afe.h')
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        for p in paths:
            (d/p).parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(kernel/p,d/p)
        def patch(raw,reverse=False):
            subprocess.run(['patch','--batch','--fuzz=0','-R' if reverse else '--forward','-p1'],input=raw,cwd=d,
                           stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True)
        carrier=git(repo,'show',lock['openwrt']['base']+':'+DUP);official=(build/AFE).read_bytes()
        patch(carrier,True); before=[sha((d/p).read_bytes()) for p in paths]
        patch(official);after=[sha((d/p).read_bytes()) for p in paths]
        need(after==[sha((kernel/p).read_bytes()) for p in paths] and all(x!=y for x,y in zip(before,after,strict=True)),
             'Source result from upstream AFE patch is not equivalent')
    return dict(**merged,verified_exports=verified,components=len(lock['component_sources']),feeds=latest,
                config_matches=True,afe_kernel=lock['kernel'],afe_paths=dict(zip(paths,after,strict=True)),
                full_image=False,board_tested=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for a in ('repo','build','kernel'):p.add_argument(a,type=Path)
    a=p.parse_args();print(json.dumps(run(a.repo,a.build,a.kernel),indent=2))
