"""Run the full selected r5 radio from reset; do not transplant a prior mailbox or module."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2];HW=HERE.parent/'2026-12-04-npu-hw-start'
sys.path.insert(0,str(HW))
import live

c=live.c;need=c.need
AREA=ROOT/'.local/maintenance-disk-20261204/npu-hw-start'
RECEIPT=HERE.parent/'2026-12-04-pcie-tail-credits/TX6P3.json'
R5='8e50cc97accbfe3d17f866b3f1dc7c2c6c6b96e7189f564924460d8a18a4b67f'
LOCK='761a11a9ce8e4ed27de132169847d44bd588004c2b63c740d786ec7dae9fddba'
PARENT='644bab4d1a756a99484ce1842a1834a3f3379b8bf78e6814400061e758c3c1ee'
CORE='bf4234e280df22b7a7db0bd1e649dc4e19a0106aa76b431728051c464a963d89'


def sha(p):return sha256(p.read_bytes()).hexdigest()
def get(p):return json.loads(p.read_bytes())


def selected_lock():
    current=ROOT/'firmware/source-lock.json'
    data=current.read_bytes()
    if sha256(data).hexdigest()!=LOCK:
        data=subprocess.check_output(['git','show','db82588c9ea9a3efa61a84ea0a0221aab3ab2645:firmware/source-lock.json'],cwd=ROOT)
    need(sha256(data).hexdigest()==LOCK,'Missing selected r5 source lock')
    return json.loads(data)


def modules(current):
    core=AREA.parent/'fwdl-retirement/core-a/mt76.ko';radio=AREA/'rro-fix-a/mt7996e.ko'
    receipt=get(RECEIPT);b=get(AREA/'rro-fix-a/module.json')
    need(sha(core)==CORE and sha(radio)==b['module']==receipt['packages']['candidate']['module']==R5 and
         receipt['packages']['rebuild_equal'] and receipt['parent_lock']==PARENT and
         receipt['source_lock']==LOCK,'Cohort mismatch')
    mods=[(core,CORE,*c._dma.MODULES[0][2:]),*c._dma.MODULES[1:]]
    need(sum(p.name=='mt7996e.ko' and h==b['parent'] for p,h,_,_ in mods)==1,'Wrong parent radio')
    if current:mods=[(radio,R5,base,entry) if p.name=='mt7996e.ko' else (p,h,base,entry) for p,h,base,entry in mods]
    return mods


def selected(parent,module):
    need(not parent and module is None,'Unexpected alternative module')
    return modules(True),LOCK,selected_lock()


def return_identity(elf,pc):
    with elf.open('rb') as fd:
        e=c.l.ELFFile(fd);s=e.get_section_by_name('.symtab')
        matches=[v for v in s.iter_symbols() if v['st_info']['type']=='STT_FUNC' and
                 isinstance(v['st_shndx'],int) and v['st_value']<=pc-4<pc<=v['st_value']+v['st_size']]
        need(len(matches)==1,'Ambiguous live return address '+hex(pc))
        sym,=matches;sec=e.get_section(sym['st_shndx']);off=pc-4-sec['sh_addr']
        return (sym.name,pc-sym['st_value'],sec.data()[off:off+4].hex())


def compare_result(h,w,wire,out,*,reference=None,reference_hash=live.RESULT,old_lock=PARENT,
                   new_lock=LOCK,radio=R5,select_modules=modules,core=CORE,manifests=None,extra=None):
    ref=reference or AREA/'tail-c/proof/result.json';need(sha(ref)==reference_hash,'Changed predecessor constructor')
    old=get(ref);now=get(out/'result.json');a=deepcopy(old);b=deepcopy(now)
    need(a.pop('lock')==old_lock and b.pop('lock')==new_lock and len(a['queues'])==len(b['queues'])==4,
         'Invalid constructor receipt')
    if manifests:need((a.pop('manifest'),b.pop('manifest'))==manifests,'Unexpected cold pair manifests')
    relocated=[]
    with tempfile.TemporaryDirectory() as tmp:
        f=Path(tmp);oldp=f/'old';newp=f/'new';oldp.mkdir();newp.mkdir()
        oldelf,=[e for e in c._dma.make(oldp,select_modules(False))[0] if e.name=='mt7996e.elf']
        newelf,=[e for e in c._dma.make(newp,select_modules(True))[0] if e.name=='mt7996e.elf']
        for before,after in zip(a['queues'],b['queues'],strict=True):
            p=before.pop('ret');q=after.pop('ret')
            left=return_identity(oldelf,p);right=return_identity(newelf,q)
            need(left==right,'Queue return site changed ownership')
            relocated.append(dict(queue=before['name'],parent=p,current=q,origin=left))
        entry=h.sym['mt7996_dma_rro_start'][0]
        with newelf.open('rb') as fd:
            e=c.l.ELFFile(fd);sym,=e.get_section_by_name('.symtab').get_symbol_by_name('mt7996_dma_rro_start')
            sec=e.get_section(sym['st_shndx']);delta=entry-sec['sh_addr'];body=sec.data()[delta:delta+sym['st_size']]
            need(sym['st_value']==entry and len(body)==636 and body==bytes(h.u.mem_read(entry,len(body))),
                 'Guest does not contain the selected complete-module entry')
    bad=[k for k in sorted(set(a)|set(b)) if a.get(k)!=b.get(k)]
    need(not bad,'Unexpected constructor differences: '+str(bad))
    proof=dict(lock=new_lock,radio=radio,core=core,entry=entry,entry_bytes=len(body),entry_sha256=sha256(body).hexdigest(),
               pci_frame_stopped=True,returns=relocated,constructor=sha(out/'result.json'),
               parent=reference_hash,wire=sha(out/'wire.json'))
    if extra:proof['selected_inputs']=extra(h,w,wire)
    (out/'selected-cohort.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n')
    live.exercise(h,w,wire,out,proof['constructor'])


if __name__=='__main__':
    with patch.object(c.st,'selected',selected):
        live.run(Path(sys.argv[1]).resolve(),compare_result)
