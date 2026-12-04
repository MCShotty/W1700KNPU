"""Boot the checked publication from reset; record the three leaf calls on the real coordinator path."""
import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from types import SimpleNamespace

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2];COLD=HERE.with_name('2026-12-04-npu-cold-admission')
OBSERVER=COLD/'workers/09-cold-observer';sys.path.insert(0,str(OBSERVER))
import cold_observer as co

CACHE=Path('/run/user')/str(os.getuid())/'w1700k-cold-leaves-18'
SCHEMA='cold-init-leaf-reset/v1';SCOPE='checked-loader-published/raw-reset/observed-no-release';MARK='LEAF_RESET '
def digest(b):return sha256(b).hexdigest()
def need(ok,why):
    if not ok:raise ValueError(why)


def inner(rt):
    from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
    from unicorn import riscv_const as rv
    boot=rt.stage_boot_module(ROOT);boot.check_sandbox(ROOT,HERE)
    import reader_boot as rb
    inputs=co.scoped(rb,ROOT,boot.INGRESS,'ingress_inputs')
    prior=co.scoped(rb,ROOT,boot.DELIVERY,'boot_candidate');peer=prior.raw.composition
    parent=inputs.parent;image=parent.image;_,older,expected=rb.read_reference(ROOT,parent)
    p=json.loads((HERE/'PAIR.json').read_bytes());meta=p['build'];rows=p['loader']['rows'];views={}
    for name,role in (('selected','parent'),('leaves','candidate')):
        code,data=[(CACHE/name/k).read_bytes() for k in ('CODE','DATA')]
        need((digest(code),digest(data))==(rows[role]['copied'],rows[role]['runtime_data']),'Unidentified loader output')
        views[name]=SimpleNamespace(code=code,data=data)
    v=views['leaves'];plan=v.data[0x6300:0x6330];ident=v.data[0x63a0:0x63a8]
    request,size=struct.unpack('<II',plan[40:48])
    need(size==256 and request!=peer.native.REQUEST and any(ident) and v.data[0x6380:0x6394]==bytes(20),'Unprovisioned boot inputs')
    h,paths=rb.observers(ROOT,parent,prior,request)
    poll=h.rv.symbols['npu_barrier_poll'];m=json.loads((parent.i['RAW']/'manifest.json').read_bytes())
    sites=boot.gate_sites(m,views['selected'].code,v.code,image.CODE,lambda *args:None)
    pre=co.initial_copy(h.cpu,image,v)
    # The inherited observer splits its L2-clear window at the original tables function.
    # This image calls the source replacement. Stop and resume at the actual guest PC.
    import test_native_wifi_boot as wifi
    finish_at=meta['symbols']['tables']['pc'];cut={}
    def finish():
        at=h.run(h.cpu.reg_read(rv.UC_RISCV_REG_PC),[finish_at]);cut['stopped']=at
        need(at==h.cpu.reg_read(rv.UC_RISCV_REG_PC)==finish_at and h.l2_writes*4==wifi.L2_BYTES and
             bytes(h.cpu.mem_read(wifi.L2,wifi.L2_BYTES))==bytes(wifi.L2_BYTES),'Incomplete original L2 write window')
        h.l2_clear_active=False
        gate,wait=h.raw_cold_ring_gate;need(gate==0x84047000 and h.run(at,[gate])==gate,'Changed selected gate')
        footprint=wifi.footprints(h);offsets=(0xa0,0xa4,0xb0,0xb4,0x180,0x190)
        def ring_words():return [h.get32(0x1ec0d000+k) for k in offsets]
        before=ring_words();need(h.run(gate,[wait])==wait and h.get32(prior.STATE+20)==1 and h.get32(prior.STATE+52)==0 and
             h.get32(image.SRAM+0x4708)==h.get32(image.SRAM+0x472c)==0 and h.cpu.reg_read(rv.UC_RISCV_REG_MSTATUS)&8 and
             before==ring_words(),'Changed parked coordinator or host ring view')
        h.contexts[0]=h.cpu.context_save();cut['resumed']=at
        return dict(footprint,host_ring_fixture_used=False,startup_ring_registers=before)
    h.finish_coordinator=finish
    loc={'public':0x8400e330,'bridge':0x84055600,'gate_call':0x8400e37a,'gate':0x84047000,'after_gate':0x8400e37e}
    aliases={'w17_first':'l2','w17_second':'tables','w17_aux_init':'aux'}
    for old,n in aliases.items():
        row=meta['redirected'][old];loc[n+'.entry']=row['new'];loc[n+'.return']=row['jalr']+4;loc[n+'.original']=row['old']
    loc.update({'clear':0x840103aa,'registration':0x84003254})
    seen=[];bus=Counter();current=None;active=False;words=0;rvptr=h.cpu
    def entry(vm,at,n,_,label):
        nonlocal active,current
        if label=='public' and h.hart==0:active=True
        if not active or h.hart!=0:return
        if label=='clear' and current!='l2' or label=='registration' and current!='aux':return
        if label.endswith('.entry'):
            need(current is None,'Nested leaf');current=label.split('.')[0]
        def reg(i):return vm.reg_read(getattr(rv,'UC_RISCV_REG_X'+str(i)))
        seen.append(dict(label=label,pc=at,ra=reg(1),sp=reg(2),s0=reg(8),a=[reg(i) for i in (10,11,12)]))
        if label.endswith('.return'):
            need(label==current+'.return','Unpaired leaf return');current=None
    def memory(vm,op,addr,n,value,_):
        nonlocal words
        if not active or h.hart!=0 or current is None:return
        if 0x3e880000<=addr<0x3e8c0000:
            if current=='l2':
                need(op!=UC_MEM_READ and n==4 and not value and addr==0x3e880000+words*4,'Out of order L2 clear')
                words+=1
        else:bus[(current,'r' if op==UC_MEM_READ else 'w',hex(addr),n)]+=1
    with boot.hooks(rvptr) as hook:
        for label,pc in loc.items():hook(UC_HOOK_CODE,lambda vm,p,n,x,label=label:entry(vm,p,n,x,label),begin=pc,end=pc)
        for low,hi in ((0x3e880000,0x3e8bffff),(0x1ec0f200,0x1ec0f203),(0x1fb50a04,0x1fb50a07),
                       (0x1fb50fe8,0x1fb50feb),(0x3e9021f0,0x3e9021f1)):
            hook(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,memory,begin=low,end=hi)
        events,coordinator,hart3,samples=boot.native_boot(h,paths,prior,peer,plan,ident,sites,poll)
    need(events==expected and rb.event_id(events)==rb.EVENT_ID==co.EVENT_PIN,'Cold boot events differ')
    need([z['label'] for z in seen]==['public','bridge','l2.entry','clear','l2.return','tables.entry','tables.return',
         'aux.entry','registration','aux.return','gate_call','gate'],'Unexpected coordinator helper/gate path')
    need(not current and words==65536 and bus['aux','r','0x1fb50a04',4]==bus['aux','w','0x1fb50a04',4]==3 and
         bus['tables','w','0x3e9021f0',2]==1 and bus['l2','w','0x1ec0f200',4]==1,'Native memory event boundary differs')
    need(seen[3]['a']==[0x3e880000,0,0x40000] and seen[4]['a'][0]==0x3e880000 and
         seen[8]['a']==[0x5f,0x84008f6e,1] and seen[9]['a'][0]==0 and seen[-1]['ra']==0x8400e37e,
         'Wrong natural clear/registration/return operands')
    need(all(s==dict(parked=[1]*8,admission=0) for s in samples) and samples,'Not all harts parked')
    need(bytes(rvptr.mem_read(image.CODE,len(v.code)))[:0x12000]==v.code[:0x12000] and
         bytes(rvptr.mem_read(0x84055600,194))==v.code[0x55600:0x55600+194] and
         bytes(rvptr.mem_read(0x84055800,meta['leaf_bytes']))==v.code[0x55800:0x55800+meta['leaf_bytes']],
         'Code span changed after publication')
    h.check_hooks()
    return dict(schema=SCHEMA,scope=SCOPE,pair=digest((HERE/'PAIR.json').read_bytes()),pre=pre,
                native_event_digest=rb.EVENT_ID,earlier_ingress=older,coordinator=coordinator,hart3_start=hart3['stopped_pc'],
                sequence=seen,clear_words=words,bus=[[*k,n] for k,n in sorted(bus.items())],closed_samples=samples,
                post_clear_observer_boundary=cut,after_gate_hits=0,physical=False,hardware_release=False,physical_data_irq_proven=False)


def main():
    ap=argparse.ArgumentParser();ap.add_argument('--root',type=Path,default=ROOT);ap.add_argument('--inner',action='store_true')
    ap.add_argument('--write',action='store_true');a=ap.parse_args()
    need(a.root.resolve()==ROOT,'Wrong checkout');rt=co.project_runtime(ROOT)
    if a.inner:print(MARK+json.dumps(inner(rt),sort_keys=True),flush=True);return
    if not CACHE.exists():subprocess.run([sys.executable,'-B',HERE/'leaf_pair.py','--export',CACHE],check=True)
    r=rt.sandbox_run(ROOT,Path(__file__),label='leaf-init-reset',marker=MARK,schema=SCHEMA,scope=SCOPE,
                     extra_paths=(HERE.relative_to(ROOT),COLD.relative_to(ROOT),OBSERVER.relative_to(ROOT)))
    data=json.dumps(r,sort_keys=True,indent=2)+'\n';dest=HERE/'BOOT.json'
    if a.write:dest.write_text(data)
    else:need(dest.read_bytes()==data.encode(),'Cold-boot receipt differs')
    print('Real wrapper executed all three linked C helpers; all eight stayed parked')


if __name__=='__main__':main()
