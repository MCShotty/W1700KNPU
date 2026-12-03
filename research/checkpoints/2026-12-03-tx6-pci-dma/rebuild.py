"""Reproduce the parent module, then rebuild only the changed TU with the identical Kbuild commands."""
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2]
S=ROOT/'.local/npu-build-scratch/native-c2'
M=S/'dec03-e5a5-tx3-audit/radio/mt76'; AREA=S/'dec03-tx6-pci-dma'
PATCH=ROOT/'firmware/overlay/openwrt/package/kernel/mt76/patches/903-w1700k-require-cold-rx-refill.patch'
BASE='810b7312d3cce8ea7c7f61067638a1ee1acf83f76c54c240b6d04cb0298790df'
PINS={'.npu.o.cmd':'792057ca0c4d555defc4c0b69e513004c02f824cb8a8b976f02913429410d390',
      '.mt76.o.cmd':'190bc330fe9ab527b63acf6e875088c1c809930d22b50ef2664d2dcd2f914bbb',
      '.mt76.ko.cmd':'52f2370655f1b54632ed778ddd3d4aa02d7f4747f63a386d9e12340a9a38c733',
      'mt76.mod':'9e6274847ff5d4c69289a8ac0b92f2deb250fa1ea7f40349a6727910c2c96b23',
      'npu.c':'78b93a31719d3b73cc79dbce884a4769122a989680c9b1f65cba670966d7fe83'}
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()


def need(ok,why):
    if not ok:raise ValueError(why)


def inner(out):
    need(Path.cwd()==M and {k:sha(M/k) for k in PINS}==PINS and sha(M/'mt76.ko')==BASE,'Parent source or Kbuild drift')
    old=(M/'npu.c').read_bytes()
    objects={n:sha(M/n) for n in (M/'mt76.mod').read_text().split()+['mt76.mod.o','.module-common.o']}
    commands=[shlex.split((M/n).read_text().splitlines()[0].split(' := ',1)[1]) for n in list(PINS)[:3]]
    tools={c[0]:sha(Path(c[0])) for c in commands}
    os.environ['PATH']=str(Path(commands[0][0]).parent)+':/usr/bin:/bin'
    outputs=[]
    for version in ('parent','fixed','repeat'):
        if version=='fixed':
            subprocess.run(['patch','--batch','--forward','--fuzz=0','-p1','-i',str(PATCH)],check=True)
            need(old!=(M/'npu.c').read_bytes() and len((M/'npu.c').read_bytes().splitlines())==len(old.splitlines())+5,
                 'Cold RX patch did not apply')
        for c in commands:subprocess.run(c,check=True,timeout=180)
        pin=sha(M/'mt76.ko');outputs.append(pin)
        if version=='parent':need(pin==BASE,'Baseline did not reproduce the exact selected core')
        if version=='fixed':shutil.copyfile(M/'mt76.ko',out/'mt76.ko')
    need(outputs[1]==outputs[2]!=BASE and {n:sha(M/n) for n in objects if n!='./npu.o'}==
         {n:v for n,v in objects.items() if n!='./npu.o'},'Unexpected object or nonrepeatable core')
    doc=dict(parent=BASE,corrected=outputs[1],repeat=outputs[2],old_source=PINS['npu.c'],source=sha(M/'npu.c'),
             patch=sha(PATCH),commands={n:PINS[n] for n in list(PINS)[:3]},toolchain=tools,
             unchanged_objects=len(objects)-1,hardware=False)
    (out/'result.json').write_text(json.dumps(doc,indent=2)+'\n');print(doc,flush=True)


def main(label):
    need(re.fullmatch('[a-z][a-z0-9-]{0,24}',label),'Invalid output label')
    sys.path.insert(0,str(ROOT/'tools'));import npu_successor_replay
    npu_successor_replay.scratch_mount()
    need(shutil.disk_usage('/mnt/c').free>(40<<30)+(8<<20) and shutil.disk_usage('/mnt/d').free>(16<<30),
         'Insufficient reserve for bounded incremental build')
    os.umask(0o077);out=AREA/label;out.mkdir()
    with (out/'build.log').open('x') as log:
        subprocess.run(['bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--dev','/dev','--proc','/proc',
                        '--size',str(96<<20),'--tmpfs','/tmp','--overlay-src',M,'--tmp-overlay',M,
                        '--bind',out,out,'--chdir',M,'/usr/bin/env','-i','HOME=/tmp','LC_ALL=C','PATH=/usr/bin:/bin',
                        'STAGING_DIR='+str(S/'current-2cca-radio-a/work/stage'),
                        '/usr/bin/python3','-B',__file__,'--inner',out],check=True,stdout=log,stderr=subprocess.STDOUT)
    need(sha(M/'mt76.ko')==BASE and sha(M/'npu.c')==PINS['npu.c'],'Preserved build was changed')
    print((out/'result.json').read_text())


if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='--inner':inner(Path(sys.argv[2]))
    else:main(sys.argv[1])
