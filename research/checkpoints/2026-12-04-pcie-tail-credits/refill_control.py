"""Isolated ARM callee control with the observed PCIe credit; never a new firmware/PCI boot claim."""
import json
import argparse
from pathlib import Path
import runpy
import struct
import sys
import tempfile
from types import SimpleNamespace
import unicorn as uc
from unicorn import arm64_const as arm

HERE=Path(__file__).resolve().parent;PRE=HERE.parent/'2026-12-04-rro-constructor'
HW=HERE.parent/'2026-12-04-npu-hw-start';sys.path.insert(0,str(PRE))
import constructor as c
from bus import BAR
from queues import World
from qualify_constructor import AREA as CTOR

AREA=CTOR.parent/'npu-hw-start';l=c.l;rd=c.rd;put=c.put;MT=c.MT


class Tape:
    def __init__(self,rows):self.rows=rows;self.pos=0;self.waits=[]
    def wire(self,serial,packet):
        c.need(self.pos<23 and serial==self.pos+1,'Outside witnessed Linux PCI prefix')
        seq,request,flags,reply=self.rows[self.pos]
        c.need(seq==serial and request==packet.hex() and flags==7,'Different concrete host request')
        self.pos+=1;return flags,bytes.fromhex(reply)
    def tick(self,n):self.waits.append(n)


def run(candidate=None):
    rows=json.loads((AREA/'tail-a/proof/trial-01/wire.json').read_bytes())
    reference=json.loads((HERE/'NATIVE.json').read_bytes())
    from hashlib import sha256
    c.need(sha256((json.dumps(rows)+'\n').encode()).hexdigest()==reference['wire_sha256'],'Different original transcript')
    sample=next(json.loads(s) for s in (AREA/'tail-b/proof/trial-01/host-rings.jsonl').read_text().splitlines()
                if json.loads(s)['serial']==337)['rings']['rro0']
    c.need(reference['tail']['335']['credits'][0]['value']==sample['registers'][2]==1535,'Wrong projected initial credit')
    lane=runpy.run_path(str(HW/'packet_lane.py'));_,data=c._dma.published()
    core=AREA.parent/'fwdl-retirement/core-a/mt76.ko'
    built=json.loads((core.parent/'result.json').read_bytes());lock=reference['source_lock']
    c.need(sha256(core.read_bytes()).hexdigest()==built['corrected']==built['repeat'] and built['lock']==lock and
           lock==json.loads((AREA/'tail-a/inputs.json').read_bytes())['firmware/source-lock.json'],'Changed parent build')
    mods=((core,built['corrected'],*c._dma.MODULES[0][2:]),*c._dma.MODULES[1:])
    build=None
    if candidate:
        folder=AREA/candidate;build=json.loads((folder/'module.json').read_bytes())
        radio=folder/'mt7996e.ko'
        c.need(sha256(radio.read_bytes()).hexdigest()==build['module']!=build['parent'] and
               [m[1] for m in mods if m[0].name==radio.name]==[build['parent']],'Wrong A/B modules')
        mods=[(radio,build['module'],base,entry) if p.name==radio.name else (p,pin,base,entry) for p,pin,base,entry in mods]
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);elfs,exports,_=c._dma.make(d,mods);tape=Tape(rows)
        h=c.Host(elfs,exports,data,'mt7996_mcu_init',peer=tape)
        w=h.queue_fixture=World(h,None);w.mcu=c.st.ProviderTransport(w);w.prepare();h.execute();u=h.u
        c.need(tape.pos==23 and h.reached and u.reg_read(l.PC)==h.sym['mt7996_mcu_init'][0] and not h.lock,
               'Did not recreate initial Linux queue allocation')
        row=next(x for x in w.rows if x['name']=='rro0');regs=BAR+row['bar']
        c.need(row['n']==sample['size'] and row['dma']==sample['retained_dma'] and
               rd(u,regs)==row['dma'] and rd(u,regs+8)==0 and row['bar']==sample['base'],'Wrong starting Linux RRO queue')
        # Only this isolated Linux regression receives these already witnessed
        # register inputs. It never sends request 335 or asserts firmware success.
        put(u,regs,sample['registers'][0]);put(u,regs+8,sample['registers'][2])
        f=(build or json.loads((AREA/'rro-fix-a/module.json').read_bytes()))['fields']
        c.need(rd(u,MT+f['hold'],1)==1 and rd(u,MT+f['mode'])==f['v3'] and rd(u,MT+f['npu'],8)==c.P,
               'Different paired host eligibility')
        flags={f['owned']:(1,1),f['prepared']:(1,1),f['claimed']:(1,1),f['irq']+28:(1,1),f['irq']+16:(0,8)}
        for off,(value,width) in flags.items():put(u,MT+off,value,width)
        rv=uc.Uc(uc.UC_ARCH_RISCV,uc.UC_MODE_RISCV32);native=rd(u,regs)|0x20000000
        base=native&~4095;top=(native+row['n']*16+4095)&~4095;rv.mem_map(base,top-base,3)
        rv.mem_write(native,b'\xa6'*(row['n']*16))
        sp=h.alloc(65536)+0xf000;h.task=u.reg_read(arm.UC_ARM64_REG_SP_EL0)
        def call(label,pc,args):
            ctx=u.context_save()
            try:
                u.reg_write(l.A[30],l.END);u.reg_write(l.SP,sp)
                for reg,v in zip(l.A,args):u.reg_write(reg,v)
                u.emu_start(pc,l.END,count=1000000);c.need(u.reg_read(l.PC)==l.END and u.reg_read(l.SP)==sp,label)
                return u.reg_read(l.A[0])
            finally:u.context_restore(ctx)
        def answer(a):u.reg_write(l.A[0],a);u.reg_write(l.PC,u.reg_read(l.A[30]));return True
        if candidate:
            return guard_cases(h,w,u,row,sp,regs,f,build,tape.pos,lock)
        def bh(n):
            depth=rd(u,h.task+16);c.need(n==512 and depth>=n,'Wrong softirq nesting');put(u,h.task+16,depth-n);return answer(0)
        kernel=lane['load'](u,AREA/'build/kernel.elf',0x17400000);u.mem_map(0x17700000,4096,5)
        services={a:n for n,a in json.loads((AREA/'build/packet-layout.json').read_bytes())['service'].items()}
        cache=h.alloc(64);put(u,kernel['radix_tree_node_cachep'],cache,8);nodes=[]
        def service(cpu,pc,width,_):
            name=services[pc];a,b,k=[cpu.reg_read(x) for x in l.A[:3]]
            if name=='kmem_cache_alloc_noprof' and a==cache:
                val=h.alloc(576);nodes.append(val);put(u,val+24,val+24,8);put(u,val+32,val+24,8);answer(val)
            elif name=='memset' and not b and any(n<=a and a+k<=n+576 for n in nodes):
                u.mem_write(a,bytes(k));answer(a)
            else:raise ValueError('Unmodeled kernel control service '+name)
        u.hook_add(uc.UC_HOOK_CODE,service,begin=0x17700000,end=0x17700fff)
        s=SimpleNamespace(h=h,w=w,u=u,rv=rv,sp=sp,out=d,call=call,stage=None)
        lane['limited_refill'](s,kernel,bh);result=json.loads((d/'limited-refill.json').read_bytes())
        result.update(isolated_linux_callee=True,projected_credit=True,native_table_is_unit_sentinel=True,
                      request_reply_prefix=tape.pos,source_lock=lock,hardware_init_run=False)
        return result


def guard_cases(h,w,u,row,sp,reg,f,build,prefix,lock):
    start=h.sym['mt7996_dma_rro_start'][0];rx=h.sym['mt76_dma_rx_queue_init'][0]
    mask=rd(u,MT+f['added'],8);enabled=rd(u,MT+f['enabled'],8)
    needed=(1<<19)|(1<<20)
    c.need((mask&enabled&needed)==needed and not (mask&sum(1<<i for i in (8,10,11,12,13,17))),'Incorrect initial NAPIs')
    cases=[('qualified',None,0),('no-provider',(f['npu'],0,8),-19),('no-rro',(f['owned'],0,1),-11),
           ('no-tx-preparation',(f['prepared'],0,1),-11),('no-tx-lease',(f['claimed'],0,1),-11),
           ('irq-fault',(f['irq']+24,0xfffffffb,4),-5),('closing',(f['irq']+29,1,1),-108),
           ('irq-not-running',(f['irq']+28,0,1),-108),
           ('unmarked',(f['hold'],0,1),None),('other-rro-mode',(f['mode'],f['v31'],4),None)]
    out=[];stores=[];napi=[];reads=[]
    def at_napi(*_):napi.append(u.reg_read(l.A[1]));u.emu_stop()
    u.hook_add(uc.UC_HOOK_CODE,at_napi,begin=rx,end=rx)
    u.hook_add(uc.UC_HOOK_MEM_WRITE,lambda _,op,a,n,v,ud:stores.append([a,n,v]),begin=BAR,end=BAR+0xfffff)
    p=h.sym['mt76_npu_io_admit'][0];u.hook_add(uc.UC_HOOK_CODE,lambda *_:reads.append(p),begin=p,end=p)
    for label,override,expected in cases:
        if override:
            off,v,n=override;before=rd(u,MT+off,n);put(u,MT+off,v,n)
        ctx=u.context_save();pre=len(reads)
        try:
            u.reg_write(l.A[0],MT);u.reg_write(l.A[30],l.END);u.reg_write(l.SP,sp);u.emu_start(start,l.END,count=20000)
            rc=c.hc.s32(u.reg_read(l.A[0])) if u.reg_read(l.PC)==l.END else None
            c.need(rc==expected and (expected is None and napi==[8] or expected is not None and not napi) and
                   not stores and rd(u,reg+8)==1535 and not w.pools[row['pool']]['used'] and rd(u,row['q']+52)==0 and
                   rd(u,MT+f['added'],8)==mask and rd(u,MT+f['enabled'],8)==enabled,'Unexpected corrected route '+label)
            out.append(dict(case=label,rc=rc,first_generic_qid=napi[0] if napi else None,credit=1535,npu_irq_checks=len(reads)-pre))
        finally:
            u.context_restore(ctx);napi.clear()
            if override:put(u,MT+off,before,n)
    return dict(isolated_linux_callee=True,projected_lifecycle=True,radio=build['module'],selection_tested=lock,
                original_pci_prefix=prefix,cases=out,bar_stores=stores,linux_shadow_pages=0,host_npu_pollers_retained=2,
                hardware_init_run=False,physical=False)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--candidate');ap.add_argument('--write',action='store_true');args=ap.parse_args()
    doc=run(args.candidate);s=json.dumps(doc,sort_keys=True,indent=2)+'\n'
    if args.write:(HERE/('RADIO_FIX.json' if args.candidate else 'REFILL.json')).write_text(s)
    else:print(s,end='')
