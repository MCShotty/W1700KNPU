"""Run the verbatim V3 constructor on a separate stack of a fresh checked endpoint."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
PRE=HERE.parent/'2026-12-04-radio-start-compare'
sys.path.insert(0,str(PRE))
import staging as st
from staging import MT,P,EP,LIFE,rd,put,need,l,g,hc,_dma
from queues import LABEL
from bus import DMA_DEV,BAR
from observe import Hooks, Observer, library

KERNEL=HERE.parents[2]/'.local/maintenance-disk-20261204/rro-constructor/build'
STOCK=KERNEL.parents[1]/'radio-start-compare/stage-e/proof'
OBJECT='1bd907d17041993dada530a50403388155b564b6f9ac54296aa83ad43ada5f61'
ROLES=[(0,i,65536,'ba') for i in range(2)]+[(1,i,65536,'elem') for i in range(128)]+[
    (2,i,65536,'msdu') for i in range(8)]+[(5,0,8192,'session')]
OPS=[(1,0)]
for slot,(role,index,_,_) in enumerate(ROLES):
    OPS.append((2,slot))
    if role in (1,5): OPS.append((3,index if role==1 else 128))
OPS.append((4,0))


def attach(h,hooks,tmp):
    obj=KERNEL/'constructor.o'; rep=json.loads((KERNEL/'build.json').read_bytes())
    need(sha256(obj.read_bytes()).hexdigest()==rep['object']==OBJECT,'Different constructor')
    resolved={k:h.sym[k][0] if k in h.sym else hooks[k] for k in rep['imports']}
    for k in rep['imports']:
        if k.startswith(('mt76','mt7996')):need(k in h.sym and k not in hooks,'Expected native '+k)
    elf=tmp/'constructor.elf'
    subprocess.run(['aarch64-linux-gnu-ld','--no-relax','-Ttext=0x17800000','-e','w1700k_v3_constructor',
        *['--defsym='+k+'='+hex(v) for k,v in resolved.items()],'-o',elf,obj],check=True,timeout=30)
    with elf.open('rb') as f:
        e=l.ELFFile(f);entry=e['e_entry']
        sections=[s for s in e.iter_sections() if s['sh_flags']&2 and s['sh_size']]
        for page in sorted({i for s in sections for i in range(s['sh_addr']>>12,((s['sh_addr']+s['sh_size']-1)>>12)+1)}):
            need(0x17800<=page<0x17900,'Misplaced constructor section')
            h.u.mem_map(page<<12,4096,5)
        for s in sections:h.u.mem_write(s['sh_addr'],s.data())
        need(entry==e.get_section_by_name('.symtab').get_symbol_by_name('w1700k_v3_constructor')[0]['st_value'],
             'Wrong constructor entry')
    return entry,rep['layout']


class Host(st.NpuCaller):
    def external(self,name,args):
        if self.stage_name=='constructor':
            u=self.u; a,b=[u.reg_read(r) for r in l.A[:2]]; caller=self.where(u.reg_read(l.A[30])-4)
            if name=='__kmalloc_large_noprof':
                if caller.startswith('mt7996_npu_rro_reset_init+'):
                    i=len(self.reset_alloc)
                    need(i<2 and (a,b)==((57536,24600)[i],3520) and not self.lock and
                         rd(u,MT+self.layout['owner'],1)==1,'Unexpected reset allocation: '+caller)
                    value=self.alloc(a);self.reset_alloc.append(value)
                else:
                    need(34052<=a<=35000 and not rd(u,LIFE+2312,8) and self.lock==[MT+2200,P+1264],
                         'Unexpected journal allocation: '+caller)
                    value=self.alloc(a)
            elif name=='get_device' and caller.startswith('mt7996_npu_rro_reset_init+'):
                need(a==EP and len(self.reset_alloc)==2,'Wrong reset endpoint');value=EP
            elif name=='__local_bh_enable_ip' and caller.startswith('mt7996_npu_rro_reset_init+'):
                need(b==512 and self.task and rd(u,self.task+16)>=b,'Unbalanced reset softirq exclusion')
                put(u,self.task+16,rd(u,self.task+16)-b);value=0
            else:return super().external(name,args)
            u.reg_write(l.A[0],value);u.reg_write(l.PC,u.reg_read(l.A[30]));return True
        return super().external(name,args)

    def reg(self,op,reg,value):
        if self.stage_name=='after-live' and op=='regmap_write' and reg==hc.SERIAL and self.regs[hc.LENGTH]==256:
            return self.late_rpc(value)
        if op!='regmap_write' or reg!=hc.SERIAL or self.regs[hc.LENGTH]!=256 or self.stage_name!='constructor':
            return super().reg(op,reg,value)
        seq=len(self.obs.history);w=self.queue_fixture
        need(seq<len(OPS) and self.order==[hc.ADDR,hc.LENGTH,hc.FLAGS] and self.lock==[MT+2200,P+1264,hc.CTRL]
             and self.regs[hc.ADDR]==hc.DMA and self.regs[hc.FLAGS]==1 and self.regs[reg]+1==value,
             'Unowned or reordered RRO mailbox')
        packet=bytes(self.u.mem_read(hc.BUF,256));a=g.words(packet);op,ordinal=OPS[seq]
        need(a[:8]==(63,2,0x3151524e,1,256,26+seq,op,0) and
             (op not in (2,3) or a[18]==ordinal),'Unexpected RRO operation: '+str((seq,a[:8],a[18])))
        self.obs.base=self.obs.table=self.obs.size=0
        if op==2:
            role,index,n,_=ROLES[ordinal];va,dma,size=w.rro[ordinal]
            need(a[19:26]==(role,index,n,va,0,dma,0) and n==size,'Wrong enrollment record')
        elif op==3:
            slot=138 if ordinal==128 else 2+ordinal
            va,dma,n=w.rro[slot];alias=g.alias(dma)
            expected=struct.pack('<II',0,0xff000000)*(n//8)
            need(bytes(self.u.mem_read(va,n))==bytes(self.obs.cpu.mem_read(alias,n))==expected and
                 a[19]==ordinal+1 and a[22]==dma,'Constructor did not initialize the actual shared extent')
            self.obs.table=0x3e90458c if ordinal==128 else 0x3e901fdc+4*ordinal
            self.obs.base,self.obs.size=alias,n
        self.order.clear();flags,reply=self.peer.wire(value,packet)
        need(flags==7 and reply==packet[:8]+b'NRR1'+packet[12:],'RRO response did not acknowledge exact request')
        if op==3:need(self.obs.mem.get32(self.obs.table)==alias and bytes(self.u.mem_read(va,n))==expected,
                      'Uncommitted publication bytes')
        self.regs[hc.FLAGS]=flags;self.u.mem_write(hc.BUF,reply);self.regs[reg]=value
        self.wires.append(dict(doorbell=value,bytes=256,op=op,sequence=a[5]))
        if seq<6 or op==4 or op==3 and (ordinal+1)%8==0:
            print('Native RRO reply',value,op,ordinal,self.obs.history[-1],flush=True)
        return 0


class World(st.StageWorld):
    def alloc_entry(self):
        u,h=self.u,self.host
        i=len(self.rro);role,index,n,group=ROLES[i]
        dev,r,idx,sz,ptr,addr=[u.reg_read(k) for k in l.A[:6]]
        need((dev,r,idx,sz)==(MT,role,index,n) and h.caller-0xf000<ptr<h.caller and
             addr==MT+h.layout[group]+index*h.layout['stride']+h.layout['dma_offset'] and
             rd(u,MT+h.layout['owner'],1) and len(h.reset_alloc)==2 and
             rd(u,MT+h.layout['reset_owner'],8)==h.reset_alloc[0] and rd(u,h.reset_alloc[0],8)==EP and
             rd(u,h.reset_alloc[0]+16,8)==h.reset_alloc[1],'Incorrect constructor allocation: '+str(i))
        if i in (0,3,4,18,34,66,98,130,138):
            j,fields=journal(h)
            need(fields[1:4]==[0,1,i] and not any(fields[6:]),'Unexpected preallocation journal')
            if i==3:need(j=='2e358ce42805eee6d1742045567ac97a768be75a005001a964e9a3e6ecb40e49',
                         'First element journal differs from predecessor')
            h.milestone('before-extent-'+str(i))
        self.pending=i

    def external(self,name,v):
        h,u=self.host,self.u;a,n,out,_,attr=v[:5]
        if name=='dma_alloc_attrs' and h.stage_name=='constructor':
            if self.active is None:
                i=len(self.rro);need(self.pending==i and n==ROLES[i][2] and a==DMA_DEV and attr==0 and
                    h.lock==[MT+2200,P+1264],'Unowned constructor DMA allocation')
                va,dma=self.mem.coherent(n,'rro-'+str(i));self.rro.append((va,dma,n));self.pending=None
            else:
                r=self.active
                need(r['idx'] in (11,12,13,17) and (a,n,attr)==(DMA_DEV,r['n']*r['stride'],0) and
                     r['entry'] and not r['desc'] and rd(u,LIFE+2248)==r['count'] and h.caller-0xf000<out<h.caller,
                     'Unexpected constructor queue descriptor')
                va,dma=self.mem.coherent(n,r['name']);r.update(desc=va,dma=dma)
            put(u,out,dma,8);u.reg_write(l.A[0],va);u.reg_write(l.PC,u.reg_read(l.A[30]));return True
        return super().external(name,v)

    def provider(self):
        r=self.active
        if r and r['idx']==17:
            a,b,c,n,stride,entry,event=[self.u.reg_read(k) for k in l.A[:7]]
            need((a,b,c,n,stride,entry,event)==(P,EP,DMA_DEV,r['n'],8,40,0),'Wrong indication queue')
            r.update(stride=stride,event=False)
        else:super().provider()


def journal(h):
    owner=rd(h.u,LIFE+2312,8);need(owner,'Missing host journal')
    raw=bytes(h.u.mem_read(owner+216,30356))
    need(raw==bytes(h.obs.cpu.mem_read(h.obs.broker+232,len(raw))),'Host/RV journals differ')
    return sha256(raw).hexdigest(),list(struct.unpack_from('<15I',raw))


def run(out):
    code,data=_dma.published();mods,lock,src=st.selected(False,None)
    manifest=json.loads(g.j.checked(_dma.PAIR/'logical/checked-pair/manifest.json',_dma.MANIFEST))
    need(all(manifest[k]['sha256']==v for k,v in src['checked_npu_pair'].items()) and
         sha256(code).hexdigest()==manifest['code']['sha256'],'Wrong NPU pair')
    mail,=struct.unpack_from('<I',data,0x6328);need(mail==st.COHERENT,'Wrong mailbox window')
    with tempfile.TemporaryDirectory() as tmp:
        folder=Path(tmp);elfs,exports,_=_dma.make(folder,mods);hooks=Hooks()
        with hooks.capture:
            peer=_dma.Peer(code,data,mail,True);wire=_dma.Trace(peer,out/'wire.json')
            h=Host(elfs,exports,data,'mt7996_mcu_init',peer=wire);u=h.u
            entry,h.layout=attach(h,exports,folder);w=h.queue_fixture=World(h,peer)
            w.tx=[];w.rro=[];w.mcu=st.ProviderTransport(w);w.prepare();h.execute()
            need(h.reached and u.reg_read(l.PC)==h.sym['mt7996_mcu_init'][0] and not h.lock and wire.pos==23,
                 'Missing dual-PCI MCU boundary')
            boundary=_dma.verify(w,wire,h.stop,False);pci=u.reg_read(l.PC);original_sp=u.reg_read(l.SP)
            stack=bytes(u.mem_read(original_sp,hc.SPTOP-original_sp))
            frames=u.context_save();h.caller=h.alloc(65536)+0xf000;h.reset_alloc=[]
            from unicorn.arm64_const import UC_ARM64_REG_SP_EL0
            h.task=u.reg_read(UC_ARM64_REG_SP_EL0)
            def invoke(label,target):
                h.stage_name=label;u.reg_write(l.SP,h.caller);u.reg_write(l.A[30],l.END);u.reg_write(l.A[0],MT)
                try:
                    u.emu_start(target,l.END,timeout=0,count=0)
                    need(u.reg_read(l.PC)==l.END and not hc.s32(u.reg_read(l.A[0])) and
                         u.reg_read(l.SP)==h.caller and not h.lock,'Incomplete '+label)
                except BaseException:
                    print(label,h.where(u.reg_read(l.PC)),h.where(u.reg_read(l.A[30])-4),wire.pos,flush=True);raise
                finally:u.context_restore(frames);h.stage_name=None
            invoke('prepare',h.sym['mt7996_npu_prepare_tx_buffers'][0])
            need(wire.pos==31 and len(w.tx)==6 and not rd(u,LIFE+2312,8),'Wrong independent TX prefix')
        hooks.bind(peer.h.cpu);h.obs=Observer(st,peer,manifest,library(KERNEL/'observe.so'),hooks)
        def milestone(label):
            j,f=journal(h)
            (out/(label+'.json')).write_text(json.dumps(dict(label=label,wire=wire.pos,journal=j,fields=f,
                effects=dict(Counter(row[0] for row in h.obs.history)),coherent_pages=w.mem.bitmap.bit_count(),
                pci_stack_unchanged=bytes(u.mem_read(original_sp,len(stack)))==stack,
                radio_commands=len(h.cmds),hardware=False),sort_keys=True)+'\n')
        h.milestone=milestone
        original=peer.h.run;peer.h.run=h.obs.run
        w.hook('mt76_npu_rro_alloc',w.alloc_entry)
        LABEL.update({11:'msdu0',12:'msdu1',13:'msdu2',17:'rro-ind'})
        state={'stage':'alloc','mmio':[]}
        def activate(name):
            need(len(w.rro)==139 and len(h.obs.history)==270 and journal(h)[1][1:7]==[0,2,139,129,129,1],
                 'Host activation before matching firmware HARDWARE')
            h.milestone('before-'+name)
            state['stage']=name
        w.hook('mt7996_rro_hw_init',lambda:activate('registers'));w.hook('mt7996_dma_rro_init',lambda:activate('queues'))
        for name in ('mt7996_wr','mt7996_rmw'):
            def record(name=name):
                if state['stage']=='registers':state['mmio'].append([name,*[u.reg_read(r) for r in l.A[1:(4 if name.endswith('rmw') else 3)]]])
            w.hook(name,record)
        try:invoke('constructor',entry)
        finally:peer.h.run=original
        j,fields=journal(h)
        need(wire.pos==301 and wire.rows[:36]==json.loads((STOCK/'wire.json').read_bytes()) and
             not any(fields[7:]) and fields[:7]==[827282002,0,2,139,129,129,1],'Incorrect completed journal/prefix')
        for slot,(va,dma,n) in enumerate(w.rro):
            role,i,_,field=ROLES[slot];p=MT+h.layout[field]+i*h.layout['stride']
            need((rd(u,p,8),rd(u,p+8,8))==(va,dma),'Driver slot ownership changed')
            if role in (1,5):
                table=0x3e90458c if role==5 else 0x3e901fdc+4*i
                need(peer.h.get32(table)==g.alias(dma) and bytes(u.mem_read(va,n))==
                     struct.pack('<II',0,0xff000000)*(n//8),'Final RRO data mismatch')
            w.mem.canary(va,dma,0);w.mem.canary(va,dma,n-4)
        regs=[['mt7996_rmw',0xa0b8,0x1000,0]]+[['mt7996_wr',r,v] for r,v in
             [(0xa008,w.rro[0][1]),(0xa00c,0),(0xa070,w.rro[1][1]),(0xa074,0)]+
             [(0xa400+4*i,w.rro[2+i][1]>>4) for i in range(128)]+
             [(0xa034,1<<31),(0xa038,0),(0xa03c,0),(0xa05c,w.rro[-1][1]),(0xa060,0x84000000),(0xa204,1)]]
        need(state['mmio']==regs and all(rd(u,BAR+r[1])==r[2] for r in regs[1:]),'RRO register writes differ')
        names=[r['name'] for r in w.rows[16:]]
        need(state['stage']=='queues' and names==['rro-ind','msdu0','msdu1','msdu2'],
             'Incorrect native queue order: '+str(names))
        need(
             u.reg_read(l.PC)==pci and u.reg_read(l.SP)==original_sp and bytes(u.mem_read(original_sp,len(stack)))==stack
             and not h.cmds and not h.packets and not rd(u,P+1468) and not any(g.j.words(peer.h.cpu,g.j.STATE+52,13)),
             'Advanced radio or physical drain')
        result=dict(lock=lock,manifest=_dma.MANIFEST,wrapper=OBJECT,reset_alloc=[57536,24600],mode='native-reset',
            full_constructor=True,independent_npu_caller=True,wire_count=wire.pos,prefix=boundary,
            previous_prefix_messages=36,journal=j,journal_header=fields,tx=w.tx,rro=w.rro,
            effects=dict(Counter(row[0] for row in h.obs.history)),mmio=regs,queues=w.rows[16:],
            pages=w.mem.bitmap.bit_count(),high_water=w.mem.bitmap.bit_length(),radio_entry_unadvanced=True,
            hardware=False,physical_drains=0)
        (out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
        print('Native constructor returned; matching journal',j,flush=True)
        from after_live import exercise
        wire.path=out/'close-wire.json'
        peer.h.run=h.obs.run
        try:exercise(h,w,wire,out)
        finally:peer.h.run=original


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('out',type=Path);run(p.parse_args().out)
