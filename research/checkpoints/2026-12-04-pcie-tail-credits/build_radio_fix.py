"""Build the candidate MT7996 module twice without modifying the selected tree."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shlex
import shutil
import struct
import subprocess
import sys
from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2]
sys.path.insert(0,str(HERE.parent/'2026-12-04-fwdl-retirement'))
import build as retire
M=retire.old.M;AREA=ROOT/'.local/maintenance-disk-20261204/npu-hw-start'
PATCH=ROOT/'firmware/overlay/openwrt/package/kernel/mt76/patches/905-w1700k-preserve-checked-rro-credits.patch'
PARENT='1499984eba34da20010c9e46c40b01dc92cf04a7bd7be2972a8ee279883add57'
OLD='9bd05a4c0d6a1eadf0fa8250d24fd34752b036eec043aa317a64c6ac0d4fd7ad'
def sha(p):return sha256(p.read_bytes()).hexdigest()
def need(x,s):
    if not x:raise ValueError(s)


def build(out):
    dma=M/'mt7996/dma.c';ko=M/'mt7996/mt7996e.ko';p=M/'mt7996'
    need(Path.cwd()==M and sha(ko)==PARENT and sha(dma)==OLD,'Wrong parent radio module')
    cmd={n:shlex.split((p/('.'+n+'.cmd')).read_text().splitlines()[0].split(' := ',1)[1])
         for n in ('dma.o','mt7996e.o','mt7996e.ko')}
    os.environ['PATH']=str(Path(cmd['dma.o'][0]).parent)+':/usr/bin:/bin'
    names=(p/'mt7996e.mod').read_text().split()+['mt7996/mt7996e.mod.o','.module-common.o']
    before={n:sha(M/n) for n in names}
    for phase in ('original','candidate','repeat'):
        if phase=='candidate':subprocess.run(['patch','--batch','--fuzz=0','--forward','-p1','-i',PATCH],check=True)
        for n in ('dma.o','mt7996e.o','mt7996e.ko'):subprocess.run(cmd[n],check=True,timeout=120)
        if phase=='original':need(sha(ko)==PARENT and all(sha(M/n)==v for n,v in before.items()),'Parent did not reproduce')
        elif phase=='candidate':shutil.copyfile(ko,out/'mt7996e.ko')
        else:need(sha(ko)==sha(out/'mt7996e.ko')!=PARENT,'Candidate not reproducible')
    changed=[n for n in names if before[n]!=sha(M/n)]
    need(len(changed)==1 and Path(changed[0]).as_posix()=='mt7996/dma.o','Unexpected object changes')
    fields={'hold':'mt76.npu_dma.hold','owned':'npu_rro_owned','prepared':'npu_txd_prepared','claimed':'npu_txd_claimed',
            'irq':'mt76.mmio.npu_irq','npu':'mt76.mmio.npu','mode':'mt76.hwrro_mode',
            'added':'mt76.napi_lifetime.added','enabled':'mt76.napi_lifetime.enabled'}
    pre=dma.read_text().split('int mt7996_init_tx_queues(',1)[0]
    src=out/'fields.c';obj=out/'fields.o'
    src.write_text(pre+'const u32 fields[] = {'+','.join('offsetof(struct mt7996_dev,'+s+')' for s in fields.values())+
                   ', MT76_HWRRO_V3, MT76_HWRRO_V3_1};\n')
    args=[a for a in cmd['dma.o'][:-4] if not a.startswith('-Wp,-MMD,')]
    subprocess.run([*args,'-g0','-iquote',str(p),'-c','-o',obj,src],check=True)
    with obj.open('rb') as fd:
        e=ELFFile(fd);sy,=e.get_section_by_name('.symtab').get_symbol_by_name('fields')
        raw=e.get_section(sy['st_shndx']).data()[sy['st_value']:sy['st_value']+sy['st_size']]
    f=dict(zip([*fields,'v3','v31'],struct.unpack('<'+'I'*(len(fields)+2),raw),strict=True))
    doc=dict(parent=PARENT,module=sha(ko),patch=sha(PATCH),selected_source=OLD,candidate_source=sha(dma),
             changed_objects=changed,unchanged_objects=len(names)-1,repeat_identical=True,fields=f)
    (out/'module.json').write_text(json.dumps(doc,sort_keys=True,indent=2)+'\n')


def launch(label):
    import re
    need(re.fullmatch('rro-fix-[a-z0-9]+',label),'Invalid build label')
    retire.space();out=AREA/label;out.mkdir(mode=0o700)
    args=['bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--proc','/proc','--dev','/dev',
          '--size',str(128<<20),'--tmpfs','/tmp','--overlay-src',M,'--tmp-overlay',M,'--bind',out,out,'--chdir',M,
          '/usr/bin/env','-i','HOME=/tmp','LC_ALL=C','PATH=/usr/bin:/bin','STAGING_DIR='+str(retire.old.S/'current-2cca-radio-a/work/stage'),
          'PYTHONPATH='+':'.join(str(ROOT/p) for p in ('tools','tests','tests/npu','.local/npu-reset/python-lib')),
          '/usr/bin/python3','-B',__file__,label,'--inner']
    with (out/'build.log').open('xb') as fd:subprocess.run(args,stdout=fd,stderr=subprocess.STDOUT,check=True)
    need(sha(M/'mt7996/mt7996e.ko')==PARENT and sha(M/'mt7996/dma.c')==OLD,'Predecessor was modified')
    return json.loads((out/'module.json').read_bytes())


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('label');ap.add_argument('--inner',action='store_true');a=ap.parse_args()
    if a.inner:build(AREA/a.label)
    else:print(json.dumps(launch(a.label)))
