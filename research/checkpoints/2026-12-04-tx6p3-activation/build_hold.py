"""Reproduce r5, stage the checked WFDMA hold, and relink the actual radio Kbuild objects."""
import argparse
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys

HERE=Path(__file__).resolve().parent;PRE=HERE.parent/'2026-12-04-pcie-tail-credits'
sys.path.insert(0,str(PRE))
import build_radio_fix as old
ROOT,M,AREA,need,sha=old.ROOT,old.M,old.AREA,old.need,old.sha
PARENT='8e50cc97accbfe3d17f866b3f1dc7c2c6c6b96e7189f564924460d8a18a4b67f'
PATCH='906-w1700k-quiesce-checked-radio-dma.patch'


def apply(p,cwd):subprocess.run(['patch','--batch','--fuzz=0','--forward','-p1','-i',p],cwd=cwd,check=True)


def inner(out):
    m=M/'mt7996';ko=m/'mt7996e.ko';need(Path.cwd()==M and sha(ko)==old.PARENT,'Unexpected predecessor')
    keys=('dma.o','mac.o','npu.o','mt7996e.o','mt7996e.ko')
    cmd={n:shlex.split((m/('.'+n+'.cmd')).read_text().splitlines()[0].split(' := ',1)[1]) for n in keys}
    os.environ['PATH']=str(Path(cmd['dma.o'][0]).parent)+':/usr/bin:/bin'
    objs=(m/'mt7996e.mod').read_text().split()+['mt7996/mt7996e.mod.o','.module-common.o']
    def snapshot():return {n:sha(M/n) for n in objs}
    apply(old.PATCH,M)
    patch=old.PATCH.with_name(PATCH)
    for phase in ('parent','candidate','repeat'):
        if phase=='candidate':apply(patch,M)
        for n in keys:subprocess.run(cmd[n],check=True,timeout=180)
        if phase=='parent':need(sha(ko)==PARENT,'Full r5 link did not reproduce');before=snapshot()
        elif phase=='candidate':shutil.copyfile(ko,out/'mt7996e.ko');selected=snapshot()
        else:need(sha(ko)==sha(out/'mt7996e.ko')!=PARENT and selected==snapshot(),'Candidate rebuild differs')
    changed=sorted(n for n in objs if selected[n]!=before[n])
    need(changed==['mt7996/dma.o','mt7996/mac.o','mt7996/npu.o'],'Unexpected object delta')
    doc=dict(parent=PARENT,module=sha(ko),objects=changed,retained=len(objs)-len(changed),patch=sha(patch),
             repeat=True,physical=False)
    (out/'module.json').write_text(json.dumps(doc,sort_keys=True,indent=2)+'\n')


def build(label):
    need(re.fullmatch(r'radio-hold-[a-z]+',label),'Invalid build destination')
    old.retire.space();out=AREA/label;out.mkdir(mode=0o700)
    args=['bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--proc','/proc','--dev','/dev',
          '--size',str(128<<20),'--tmpfs','/tmp','--overlay-src',M,'--tmp-overlay',M,'--bind',out,out,'--chdir',M,
          '/usr/bin/env','-i','HOME=/tmp','LC_ALL=C','PATH=/usr/bin:/bin','STAGING_DIR='+str(old.retire.old.S/'current-2cca-radio-a/work/stage'),
          'PYTHONPATH='+':'.join(str(ROOT/p) for p in ('tools','tests','tests/npu','.local/npu-reset/python-lib')),
          '/usr/bin/python3','-B',__file__,'inner',label]
    with (out/'build.log').open('xb') as f:subprocess.run(args,stdout=f,stderr=subprocess.STDOUT,check=True)
    need(sha(M/'mt7996/mt7996e.ko')==old.PARENT,'Predecessor changed')
    return json.loads((out/'module.json').read_bytes())


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=('build','inner'));p.add_argument('label')
    a=p.parse_args()
    if a.action=='inner':inner(AREA/a.label)
    else:print(json.dumps(build(a.label)))
