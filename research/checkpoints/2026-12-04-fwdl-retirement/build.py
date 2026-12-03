"""Build in temporary overlays with read-only predecessors and bounded D-backed outputs."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREVIOUS = HERE.parent / '2026-12-03-tx6-pci-dma'
sys.path[:0] = [str(PREVIOUS), str(ROOT / 'tools')]
import package as pkg
import rebuild as old
from selection import FIXED as PARENT_CORE, LOCK as PARENT_LOCK

AREA = ROOT / '.local/maintenance-disk-20261204/fwdl-retirement'
PATCH = ROOT / 'firmware/overlay/openwrt/package/kernel/mt76/patches/904-w1700k-bound-fwdl-retirement.patch'
PATCH_PIN = 'da2691b448c16b01232ac0384a22e9b06e3ab33bd93a052c14a263f2c22db5ef'
DMA_CMD = '5c70bc9760bb0336b19903fbc431aaf658400fc95accc1c027a7bf5ed1d1ae0b'
DMA_SRC = 'ce9e6a95af1163addcacc061d4d1635a10de06a922f630e150349175f993d4de'
PARENT = 'd7cb3581b8bb161fa8550e9926c09c5ca67b49ab'
need, sha = old.need, old.sha


def space():
    import npu_successor_replay as replay
    replay.scratch_mount()
    need(AREA.resolve()==AREA and min(shutil.disk_usage('/mnt/d').free,shutil.disk_usage(ROOT).free)>
         (16<<30)+(64<<20),'Insufficient reserve on the canonical WSL output volume')


def build(out):
    m=old.M
    pins={**old.PINS,'.dma.o.cmd':DMA_CMD,'dma.c':DMA_SRC}
    need(Path.cwd()==m and all(sha(m/k)==v for k,v in pins.items()) and sha(m/'mt76.ko')==old.BASE and
         sha(old.PATCH)=='db96e3cd14aec12441454349dd004884bdc7245eba7d42e19c7d2a1f9fb16227' and
         sha(PATCH)==PATCH_PIN,'Wrong build or patch inputs')
    cmds={name:shlex.split((m/('.'+name+'.cmd')).read_text().splitlines()[0].split(' := ',1)[1])
          for name in ('npu.o','dma.o','mt76.o','mt76.ko')}
    os.environ['PATH']=str(Path(cmds['dma.o'][0]).parent)+':/usr/bin:/bin'
    parent_obj={}
    for phase,patch,unit in [('parent',old.PATCH,'npu.o'),('selected',PATCH,'dma.o'),('repeat',None,'dma.o')]:
        if patch:subprocess.run(['patch','--batch','--fuzz=0','--forward','-p1','-i',patch],check=True)
        for name in (unit,'mt76.o','mt76.ko'):
            subprocess.run(cmds[name],check=True,timeout=180)
        core=sha(m/'mt76.ko')
        objects={p:sha(m/p) for p in (m/'mt76.mod').read_text().split()+['mt76.mod.o','.module-common.o']}
        if phase=='parent':
            need(core==PARENT_CORE,'Parent r3 module did not reproduce')
            parent_obj=objects
        elif phase=='selected':
            changed=[p for p in objects if objects[p]!=parent_obj[p]]
            need(changed==['./dma.o'] and core!=PARENT_CORE,'Change not limited to dma.o')
            shutil.copyfile(m/'mt76.ko',out/'mt76.ko')
        else:
            need(core==sha(out/'mt76.ko'),'r4 module did not reproduce')
    doc=dict(parent=PARENT_CORE,corrected=core,repeat=core,patch=PATCH_PIN,change=changed,
             unchanged_objects=len(objects)-1,source=sha(m/'dma.c'),lock=sha(ROOT/'firmware/source-lock.json'))
    (out/'result.json').write_text(json.dumps(doc,indent=2)+'\n')


def package(out):
    os.umask(0o022)
    os.environ.pop('STAGING_DIR',None)
    radio=AREA/'core-a'
    built=json.loads((radio/'result.json').read_bytes())
    lock=json.loads((ROOT/'firmware/source-lock.json').read_bytes())
    parent=pkg.git(ROOT,'show',PARENT+':firmware/source-lock.json')
    need(sha256(parent).hexdigest()==PARENT_LOCK and sha(ROOT/'firmware/source-lock.json')==built['lock']
         and sha(radio/'mt76.ko')==built['corrected']==built['repeat'] and built['patch']==PATCH_PIN,
         'Unbound package inputs')
    os.environ.update(PATH=f'{pkg.TC}/bin:{pkg.HOST}/bin:/usr/local/bin:/usr/bin:/bin',SOURCE_DATE_EPOCH='1793145600')
    makefile=pkg.PREP/pkg.PKGPATH
    need(sha(makefile)=='c0975de38e1f6586edc87fced528c75360a933fc933e9c86d708f7385d08c822','Wrong base recipe')
    makefile.write_bytes(makefile.read_bytes().replace(b'PKG_RELEASE:=2\n',b'PKG_RELEASE:=3\n'))
    need(sha(makefile)=='9e3c849f9fa270eff50679f16dfa60dc11e7a66636fefbdad648bfc2fcd443f5','Wrong r3 recipe')
    before=pkg.native_kmod(out/'parent',old.AREA/'radio-a/mt76.ko',radio/'result.json')
    shutil.copyfile(PATCH,pkg.PREP/pkg.PKG/'patches'/PATCH.name)
    checked=pkg.materialize(lock)
    after=pkg.native_kmod(out/'selected',radio/'mt76.ko',radio/'result.json')
    relation=subprocess.check_output([pkg.HOST/'bin/apk','version','--test',before['version'],after['version']],text=True).strip()
    need(relation=='<' and before['version'].endswith('-r3') and after['version'].endswith('-r4') and
         before['depends']==after['depends'] and before['installed']!=after['installed'],'Wrong APK upgrade or ABI')
    doc=dict(source_lock=built['lock'],export=checked,parent=before,selected=after,full_fit=False,hardware=False)
    (out/'result.json').write_text(json.dumps(doc,indent=2)+'\n')


def launch(task,label):
    space();os.umask(0o077)
    need(re.fullmatch('[a-z][a-z0-9-]{0,24}',label),'Bad label')
    AREA.mkdir(parents=True,exist_ok=True);out=AREA/label;out.mkdir()
    overlays=[old.M] if task=='core' else [pkg.PREP,pkg.KBUILD]
    args=['bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--proc','/proc','--dev','/dev',
          '--size',str(192<<20),'--tmpfs','/tmp']
    for p in overlays:args+=['--overlay-src',p,'--tmp-overlay',p]
    if task=='apk':args+=['--ro-bind',pkg.ABI,pkg.KBUILD/'.vermagic']
    args+=['--bind',out,out,'--chdir',old.M if task=='core' else ROOT,'/usr/bin/env','-i','HOME=/tmp','LC_ALL=C',
           'PATH=/usr/bin:/bin','STAGING_DIR='+str(old.S/'current-2cca-radio-a/work/stage'),
           'PYTHONPATH='+':'.join(str(ROOT/p) for p in ('tools','tests','tests/npu','.local/npu-reset/python-lib')),
           '/usr/bin/python3','-B',__file__,task,str(out),'--inner']
    with (out/'build.log').open('xb') as log:subprocess.run(args,stdout=log,stderr=subprocess.STDOUT,check=True)
    need(sha(old.M/'mt76.ko')==old.BASE and sha(old.M/'dma.c')==DMA_SRC,'Changed read-only predecessor')
    print((out/'result.json').read_text())


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('task',choices=('core','apk'));p.add_argument('where')
    p.add_argument('--inner',action='store_true');a=p.parse_args()
    if a.inner:(build if a.task=='core' else package)(Path(a.where))
    else:launch(a.task,a.where)
