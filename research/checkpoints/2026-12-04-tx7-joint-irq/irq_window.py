"""Two outer-scheduled guest CPUs: keep the registered native ISR live across the radio stop."""
from hashlib import sha256
from pathlib import Path

from unicorn import UC_HOOK_CODE
from unicorn.arm64_const import UC_ARM64_REG_PSTATE, UC_ARM64_REG_SP_EL0
from r6_cohort import c,need

l,rd,put,MT=c.l,c.rd,c.put,c.MT
SOC=0x1e900000;STATUS=0x30d030;MASK=(0x30d034,0x30d038)
IRQ=MT+26832;LOCK=MT+26744;MUTEX=MT+2200


def reply(u,value=0):
    u.reg_write(l.A[0],value&((1<<64)-1));u.reg_write(l.PC,u.reg_read(l.A[30]));return True


def joins(s,trace):
    u,h=s.u,s.h;base=h.sym['mt76_npu_disable_irqs'][0];hooks=[]
    for offset,line in ((0x224,70),(0x230,71),(0x19c,None)):
        pc=base+offset;word=rd(u,pc)
        need(word>>26==0x25,'Expected a linked BL at '+hex(pc))
        imm=word&0x3ffffff;target=pc+4*(imm-(1<<26) if imm&(1<<25) else imm)
        def call(vm,a,n,_,line=line,target=target):
            need(h.lock==[MUTEX] and not rd(u,LOCK) and [rd(u,IRQ+8,8),rd(u,IRQ+16,8),rd(u,IRQ+28,1)]==[3,3,0]
                 and (line is None or u.reg_read(l.A[0])==line),'Wrong native IRQ join context')
            trace.append(['call',line,target])
        def returned(vm,a,n,_,line=line):
            need(h.lock==[MUTEX] and not rd(u,LOCK),'Stop returned with a spinlock');trace.append(['return',line])
        hooks.extend((u.hook_add(UC_HOOK_CODE,call,begin=pc,end=pc),u.hook_add(UC_HOOK_CODE,returned,begin=pc+4,end=pc+4)))
    return hooks


def napi_prep(u):
    obj=Path(__import__('r6_cohort').__file__).resolve().parents[3]/'.local/npu-build-scratch/native-c2/current-2cca-kernel-c/kbuild/net/core/dev.o'
    need(sha256(obj.read_bytes()).hexdigest()=='bcaf90d441f1aa8374aa0eb466bf44363e4178ffb69d84bd28d3dccca3d472e8','Different NAPI kernel object')
    with obj.open('rb') as fd:
        e=l.ELFFile(fd);sym,=e.get_section_by_name('.symtab').get_symbol_by_name('napi_schedule_prep')
        idx=sym['st_shndx'];off=sym['st_value'];size=sym['st_size']
        need((off,size)==(0xbf0,0x58) and not any(off<=r['r_offset']<off+size for t in e.iter_sections()
             if t['sh_type'] in ('SHT_REL','SHT_RELA') and t['sh_info']==idx for r in t.iter_relocations()),'Relocated NAPI prep')
        body=e.get_section(idx).data()[off:off+size]
    addr=0x17900000;need(not any(a<=addr<=b for a,b,_ in u.mem_regions()),'NAPI code address occupied')
    u.mem_map(addr,4096,5);u.mem_write(addr,body);return addr


class Window:
    def __init__(self,s,index):
        self.s=s;self.i=index;self.events=[];self.queued=False;self.active=False;self.wait=None;self.phase=None
        self.line,self.handler,self.q=s.h.registered_rx[index]
        self.napi=MT+2400+(19+index)*496;self.bit=1<<(16+index)
        need((self.line,self.handler,self.q)==(70+index,s.h.sym['mt76_npu_irq_handler'][0],MT+13416+(19+index)*128)
             and rd(s.u,self.q+88,8)==MT and self.napi in s.w.napis and s.w.napis[self.napi][2],'Unregistered queue or NAPI')

    def service(self,name,v):
        s=self.s;u=s.u;m=s.mem;a,b,k,d=v[:4];e=self.events;line=self.line
        if name=='synchronize_irq':
            need(self.phase=='stop' and a in (70,71) and s.h.lock==[MUTEX] and not rd(u,LOCK),'Wrong IRQ waiter')
            if a==line and self.active:
                need(self.wait is None and not m.get32(SOC+STATUS),'Did not actually block with cleared pending bits')
                self.wait=(u.reg_read(l.PC),u.reg_read(l.A[30]),u.reg_read(l.SP))
                e.append(['wait',a]);u.emu_stop();return True
            e.append(['joined',a]);return reply(u)
        if name=='synchronize_rcu':
            need(self.phase=='stop' and not self.active and [v[1] for v in e if v[0]=='joined']==[70,71],
                 'Grace period returned before threaded/IRQ joins')
            e.append(['grace']);return reply(u)
        if self.phase=='irq' and name=='regmap_read' and b in (*MASK,STATUS):
            need(a==l.REGMAP and rd(u,LOCK),'Unlocked IRQ read')
            value=m.get32(SOC+b);put(u,k,value);e.append(['irq-read',b,value]);return reply(u)
        if self.phase=='irq' and name=='regmap_update_bits_base' and b in MASK:
            need(a==l.REGMAP and b==MASK[self.i] and k==self.bit and not d and not any(v[4:]) and rd(u,LOCK),'Wrong ISR mask')
            m.put32(SOC+b,m.get32(SOC+b)&~k);e.append(['irq-mask',k]);return reply(u)
        if name=='regmap_write' and b==STATUS:
            before=m.get32(SOC+b);need(a==l.REGMAP and k==self.bit and before&k and rd(u,LOCK),'Bad W1C')
            m.put32(SOC+b,before&~k);e.append([self.phase+'-ack',k]);return reply(u)
        if name=='napi_schedule_prep':
            need(self.phase=='irq' and a==self.napi and rd(u,LOCK) and not rd(u,a+16,8),'Bad NAPI prep state')
            e.append(['native-napi-prep',a]);u.reg_write(l.PC,self.prep);return True
        if name=='__napi_schedule':
            need(self.phase=='irq' and a==self.napi and rd(u,a+16,8)&1 and not self.queued,'Wrong NAPI scheduling')
            self.queued=True;e.append(['enqueue-napi',a]);return reply(u)
        return self.old(name,v)

    def run(self,stage,entry,args,*,expected_rc=-95):
        s=self.s;u,h,w=s.u,s.h,s.w;self.old=w.external;orig=u.context_save();m=s.mem
        need(stage=='locked-force' and not h.lock and not m.get32(SOC+STATUS),'Wrong process entry')
        if self.i:self.prep=napi_prep(u)
        task=h.alloc(4096);put(u,task+16,1<<16);irq_sp=h.alloc(65536)+0xf000
        cut=self.handler+(0x19c if self.i else 0x50);expect=0xa94153f3 if self.i else 0xf9800291
        need(rd(u,cut)==expect and rd(u,self.handler+0x54)==0x885ffe81 and irq_sp!=s.sp,'Unreviewed ISR cut')
        def run(pc,end):
            u.emu_start(pc,end,count=2000000);return u.reg_read(l.PC)
        def frame(sp,top):
            need(0<top-sp<=4096,'Bad task stack extent');return sha256(bytes(u.mem_read(sp,top-sp))).hexdigest()
        first=s.wire.pos;w.external=self.service;s.stage=stage;h.stage_name='hardware-start-test'
        try:
            self.phase='irq';self.active=True;m.put32(SOC+STATUS,self.bit)
            u.reg_write(UC_ARM64_REG_SP_EL0,task);u.reg_write(UC_ARM64_REG_PSTATE,u.reg_read(UC_ARM64_REG_PSTATE)|0x80)
            u.reg_write(l.SP,irq_sp);u.reg_write(l.A[30],l.END);u.reg_write(l.A[0],self.line);u.reg_write(l.A[1],self.q)
            need(run(self.handler,cut)==cut and u.reg_read(l.SP)==irq_sp-96 and not rd(u,LOCK) and
                 [u.reg_read(l.A[i]) for i in (20,21,22,23,25)]==[LOCK,MT,self.line,self.i,c.P] and
                 self.queued==bool(self.i) and m.get32(SOC+STATUS)==(0 if self.i else self.bit),'Unexpected suspended ISR')
            irq_ctx=u.context_save();irq_frame=frame(irq_sp-96,irq_sp);self.events.append(['irq-cut',self.line,cut-self.handler])
            u.context_restore(orig);self.phase='stop'
            for r,x in zip(l.A,args):u.reg_write(r,x)
            u.reg_write(l.SP,s.sp);u.reg_write(l.A[30],l.END);stop=run(entry,l.END)
            need(self.wait and stop==self.wait[0] and s.wire.pos==first and h.lock==[MUTEX] and not rd(u,IRQ+28,1)
                 and not rd(u,LOCK) and not rd(u,self.q+8) and not m.get32(SOC+STATUS) and
                 frame(irq_sp-96,irq_sp)==irq_frame,'Process did not park on outstanding ISR')
            process=u.context_save();proc_frame=frame(self.wait[2],s.sp);self.phase='irq';u.context_restore(irq_ctx)
            seen=len(self.events)
            need(run(cut,l.END)==l.END and u.reg_read(l.SP)==irq_sp and u.reg_read(l.A[0])==1 and h.lock==[MUTEX] and
                 len(self.events)==seen and frame(self.wait[2],s.sp)==proc_frame,'Late ISR touched provider, NAPI, or sleeping process')
            self.active=False;self.events.append(['irq-return',self.line]);self.phase='stop';u.context_restore(process)
            need((u.reg_read(l.PC),u.reg_read(l.A[30]),u.reg_read(l.SP))==self.wait,'Corrupt stopped CPU context')
            need(run(stop,l.END)==l.END and u.reg_read(l.SP)==s.sp and not h.lock,'Unbalanced resumed stop')
            rc=c.hc.s32(u.reg_read(l.A[0]));s.calls.append(dict(stage=stage,rc=rc,first=first,after=s.wire.pos))
            need(rc==expected_rc and self.events.count(['wait',self.line])==self.events.count(['irq-return',self.line])==1
                 and self.events[-1]==['grace'],'Unexpected join completion')
            self.frames=dict(irq=irq_frame,process=proc_frame,cut=cut-self.handler,disjoint=True)
            return rc
        finally:
            w.external=self.old;s.stage=None;h.stage_name=None;self.phase=None;u.context_restore(orig)
