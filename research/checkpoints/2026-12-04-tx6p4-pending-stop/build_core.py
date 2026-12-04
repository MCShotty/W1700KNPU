"""Build the checked CPU publication change in a read-only predecessor Kbuild overlay."""
import argparse
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2]
sys.path.insert(0,str(HERE.parent/'2026-12-04-pcie-tail-credits'))
import build_radio_fix as radio
M,AREA,need,sha=radio.M,radio.AREA,radio.need,radio.sha
PARENT='bf4234e280df22b7a7db0bd1e649dc4e19a0106aa76b431728051c464a963d89'
PATCH=radio.PATCH.with_name('907-w1700k-join-checked-npu-publishers.patch')
SOURCES=('dma.c','npu.c','mt76.h')


def apply(p,d):
    result=subprocess.run(['patch','--batch','--no-backup-if-mismatch','--fuzz=0','--forward','-p1','-i',p],
                          cwd=d,capture_output=True,text=True)
    need(not result.returncode and not re.search(r'offset|fuzz|FAILED',result.stdout+result.stderr,re.I),'Patch no longer matches: '+p.name)


def inner(out):
    need(Path.cwd()==M and sha(M/'mt76.ko')==radio.retire.old.BASE,'Unexpected base core')
    for patch in (radio.retire.old.PATCH,radio.retire.PATCH):apply(patch,M)
    keys=('npu.o','dma.o','mt76.o','mt76.ko')
    cmd={n:shlex.split((M/('.'+n+'.cmd')).read_text().splitlines()[0].split(' := ',1)[1]) for n in keys}
    os.environ['PATH']=str(Path(cmd['dma.o'][0]).parent)+':/usr/bin:/bin'
    names=(M/'mt76.mod').read_text().split()+['mt76.mod.o','.module-common.o']
    for phase in ('parent','candidate','repeat'):
        if phase=='candidate':apply(PATCH,M)
        for n in keys:subprocess.run(cmd[n],check=True,timeout=180)
        pin=sha(M/'mt76.ko');obj={n:sha(M/n) for n in names}
        if phase=='parent':need(pin==PARENT,'Selected r6 core did not reproduce');before=obj
        elif phase=='candidate':shutil.copyfile(M/'mt76.ko',out/'mt76.ko');after=obj
        else:need(pin==sha(out/'mt76.ko')!=PARENT and obj==after,'Candidate is not reproducible')
    changed=sorted(n for n in before if before[n]!=after[n])
    need(changed==['./dma.o','./npu.o'],'Unexpected module changes')
    doc=dict(parent=PARENT,module=pin,patch=sha(PATCH),objects=changed,unchanged=len(names)-len(changed),
             repeat=True,headers_layout_unchanged=True,hardware=False)
    (out/'core.json').write_text(json.dumps(doc,sort_keys=True,indent=2)+'\n')


def no_npu(out):
    need(Path.cwd()==M and sha(M/'mt76.ko')==radio.retire.old.BASE,'Unexpected base core')
    for patch in (radio.retire.old.PATCH,radio.retire.PATCH):apply(patch,M)
    cmd=shlex.split((M/'.dma.o.cmd').read_text().splitlines()[0].split(' := ',1)[1])
    for flag in ('-DCONFIG_MT76_NPU','-DCONFIG_MT7996_NPU'):
        need(cmd.count(flag)==1,'Unexpected configuration');cmd.remove(flag)
    os.environ['PATH']=str(Path(cmd[0]).parent)+':/usr/bin:/bin'
    rows={}
    for name in ('parent','candidate'):
        if name=='candidate':apply(PATCH,M)
        obj=out/(name+'.o');cmd[cmd.index('-o')+1]=str(obj);subprocess.run(cmd,check=True)
        symbols=subprocess.check_output(['aarch64-linux-gnu-nm','-u',obj],text=True)
        rows[name]=sorted(s.split()[-1] for s in symbols.splitlines())
        need(not any(sym.startswith('mt76_npu_') for sym in rows[name]),'Disabled build imports NPU services')
    need(rows['parent']==rows['candidate'],'Disabled DMA object externals changed')
    (out/'off.json').write_text(json.dumps(dict(parent=sha(out/'parent.o'),candidate=sha(out/'candidate.o'),
        undefined_count=len(rows['candidate']),undefined_equal=True,npu_undefined=[],full_module=False),sort_keys=True,indent=2)+'\n')


def build(label,off=False):
    need(re.fullmatch(('publish-off' if off else 'publish-core')+'-[a-z]+',label),'Invalid build label')
    radio.retire.space();out=AREA/label;out.mkdir(mode=0o700)
    cmd=['bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--proc','/proc','--dev','/dev',
         '--size',str(176<<20),'--tmpfs','/tmp','--overlay-src',M,'--tmp-overlay',M,'--bind',out,out,'--chdir',M,
         '/usr/bin/env','-i','HOME=/tmp','LC_ALL=C','PATH=/usr/bin:/bin','STAGING_DIR='+str(radio.retire.old.S/'current-2cca-radio-a/work/stage'),
         'PYTHONPATH='+':'.join(str(ROOT/n) for n in ('tools','tests','tests/npu','.local/npu-reset/python-lib')),
         '/usr/bin/python3','-B',__file__,'inneroff' if off else 'inner',label]
    with (out/'build.log').open('xb') as fd:subprocess.run(cmd,stdout=fd,stderr=subprocess.STDOUT,check=True)
    need(sha(M/'mt76.ko')==radio.retire.old.BASE,'Changed the earlier workspace')
    return json.loads((out/('off.json' if off else 'core.json')).read_bytes())


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('action',choices=('off','build','inner','inneroff'));p.add_argument('label')
    p.add_argument('--write',action='store_true')
    a=p.parse_args()
    if a.action in ('inner','inneroff'):(no_npu if a.action=='inneroff' else inner)(AREA/a.label)
    else:
        doc=build(a.label,a.action=='off')
        if a.write:
            need(a.action=='off','Core selection has its own receipt');(HERE/'NPU_OFF.json').write_text(json.dumps(doc,sort_keys=True,indent=2)+'\n')
        else:print(json.dumps(doc,sort_keys=True))
