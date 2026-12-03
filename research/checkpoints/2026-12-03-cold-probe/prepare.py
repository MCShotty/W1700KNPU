"""Materialize tx6 in a new Linux tree using the verified predecessor's local Git objects."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[3]
S=ROOT/'.local/npu-build-scratch/native-c2'
AREA=S/'dec03-r38728-cold-probe'
sys.path.insert(0,str(ROOT/'tools'))
import prepare_build as prep


def main():
    os.umask(0o022)
    if not S.is_mount() or S.resolve()!=S or AREA.is_symlink():raise ValueError('Missing native scratch mount')
    def capacity(minimum):
        free=shutil.disk_usage('/mnt/c').free
        if free<minimum:raise ValueError('C: storage reserve; not launching the next step')
    capacity(41*(1<<30))
    old=S/'dec03-3e26-tx5p1'
    prior=json.loads((old/'firmware/source-lock.json').read_bytes())
    src=old/prior['build_directory']
    lock=json.loads((ROOT/'firmware/source-lock.json').read_bytes())
    dest=AREA/'selected'/lock['build_directory']
    if dest.exists() or not (src/'.git').is_dir():raise ValueError('Not a fresh selected worktree')
    dest.parent.mkdir(parents=True,exist_ok=True)
    os.environ.update(GIT_ALLOW_PROTOCOL='file',HOME='/home/captain',PATH='/usr/local/bin:/usr/bin:/bin',LC_ALL='C')
    def clone(p,q,tip,url):
        capacity(40*(1<<30))
        if subprocess.check_output(['git','-C',p,'rev-parse','HEAD'],text=True).strip()!=tip:raise ValueError('Wrong source tip')
        subprocess.run(['git','clone','--local','--no-checkout','--',p,q],check=True)
        subprocess.run(['git','-C',q,'checkout','--detach',tip],check=True)
        subprocess.run(['git','-C',q,'remote','set-url','origin',url],check=True)
    clone(src,dest,lock['openwrt']['base'],lock['openwrt']['url'])
    prep.apply('openwrt',dest,lock)
    for name,feed in lock['feeds'].items():
        clone(src/'feeds'/name,dest/'feeds'/name,feed['commit'],feed['url'])
    prep.apply('luci',dest/'feeds/luci',lock)
    for command in (['./scripts/feeds','update','-i'],['./scripts/feeds','install','-a']):
        capacity(40*(1<<30));subprocess.run(command,cwd=dest,check=True,timeout=900)
    shutil.copy2(ROOT/'firmware/build.config',dest/'.config')
    capacity(40*(1<<30));subprocess.run(['make','-j1','defconfig'],cwd=dest,check=True,timeout=600)
    if (dest/'.config').read_bytes()!=(ROOT/'firmware/build.config').read_bytes():raise ValueError('defconfig drift')
    print('Fresh native selected source, feeds and defconfig verified',dest)


if __name__=='__main__':main()
