"""Instruction-level unit controls for the linked cold gate; engine witnesses are synthetic."""
import hashlib
import json
from pathlib import Path
import sys

import npu_image
from unicorn import Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_CODE, UC_HOOK_MEM_READ
from unicorn import riscv_const as rv

CODE,SRAM=npu_image.CODE,npu_image.SRAM
REG=0x1ec0d000; STACK=0x44000000; END=CODE+0x100; POOL=0x83000000
OFF=(0xa0,0xb0,0x180,0x190,0xa4,0xb4)
GOOD=[POOL+0x10000,POOL+0x60000,POOL+0x80000,POOL+0xffd000,1024,512]
CACHED=(0x4718,0x4714,0x4710,0x470c,0x4728,0x4724)
R=[getattr(rv,'UC_RISCV_REG_X'+str(i)) for i in range(32)]
PC,MIE=rv.UC_RISCV_REG_PC,rv.UC_RISCV_REG_MSTATUS


def need(ok,msg):
    if not ok:raise ValueError(msg)


class Edge:
    def __init__(self,code,syms):
        self.s=syms;u=self.u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32)
        u.mem_map(CODE,(len(code)+4095)&~4095);u.mem_write(CODE,code)
        for a,n in ((SRAM,32768),(REG,4096),(STACK,32768)):u.mem_map(a,n)
        self.b=syms['npu_emulation_barrier_state'];self.a=syms['npu_emulation_admission_state']
        self.calls=[];self.irq=syms['w1700k_cold_ring_irq_window'];self.stack_bytes=0
        self.call('npu_barrier_init',self.b)
        self.put(self.a,1)
        u.reg_write(R[2],STACK+0x4000);u.reg_write(R[1],END)
        u.reg_write(PC,syms['w1700k_cold_ring_gate']);u.reg_write(MIE,8)
        u.hook_add(UC_HOOK_MEM_READ,lambda cpu,k,a,n,v,x:self.calls.append(a-REG),begin=REG,end=REG+4095)
        self.set_regs(GOOD)

    def put(self,a,v):self.u.mem_write(a,int(v).to_bytes(4,'little'))
    def get(self,a):return int.from_bytes(self.u.mem_read(a,4),'little')
    def set_regs(self,values):
        for offset,x in zip(OFF,values,strict=True):self.put(REG+offset,x)

    def step(self,returned=False):
        u=self.u;pc=u.reg_read(PC);skip=pc==self.irq
        def at_window(cpu,*_):
            nonlocal skip
            if skip:skip=False
            else:cpu.emu_stop()
        def frame(cpu,*_):
            used=STACK+0x4000-cpu.reg_read(R[2])
            need(0<=used<0x4000,'Coordinator crossed its stack slot')
            self.stack_bytes=max(used,self.stack_bytes)
        hook=u.hook_add(UC_HOOK_CODE,at_window,begin=self.irq,end=self.irq)
        stack_hook=u.hook_add(UC_HOOK_CODE,frame)
        try:u.emu_start(pc,END,count=10000,timeout=1_000_000)
        finally:u.hook_del(hook);u.hook_del(stack_hook)
        need(u.reg_read(PC)==(END if returned else self.irq) and u.reg_read(MIE)&8,'Wrong gate or disabled IRQs')

    def call(self,name,*args):
        u=self.u;ctx=u.context_save()
        try:
            u.reg_write(R[2],STACK+0x7f00);u.reg_write(R[1],END)
            for reg,value in zip(R[10:],args):u.reg_write(reg,value)
            u.emu_start(self.s[name],END,count=4000,timeout=1_000_000)
            need(u.reg_read(PC)==END and u.reg_read(R[2])==STACK+0x7f00,'Incomplete '+name)
            return u.reg_read(R[10])
        finally:u.context_restore(ctx)

    def authorize(self):
        # Only the release controls in this isolated unit inject hypothetical engine witnesses.
        for hart in range(1,8):self.call('npu_barrier_poll',self.b,hart,STACK+0x40)
        for domain in range(5):need(self.call('npu_barrier_record_drain',self.b,domain,1)==1,'Witness not recorded')
        for op in ('prepare','release'):need(self.call('npu_barrier_'+op,self.b,1)==1,'Missing '+op)

    def bind(self):
        v=self.s['npu_emulation_control_v2_state'];c=self.s['npu_emulation_cold_setup_state']
        z=self.s['npu_emulation_bootstrap_state']
        for addr,val in ((z,0x31505342),(z+8,6),(z+72,POOL),(z+76,256),(v,11),(v+8,12),
                         (self.a+12,12),(c+8,24),(c+16,11),(c+24,12),(c+48,0x20000000),(c+52,0x100000)):
            self.put(addr,val)

    def arm(self):
        for hart in range(1,8):need(self.call('npu_barrier_refreshed',self.b,hart,1)==1,'Missing worker refresh')
        need(self.call('npu_barrier_arm',self.b,1)==1,'ARM should succeed')

    def cache(self):return [self.get(SRAM+x) for x in CACHED]
    def ready(self):return self.get(self.b+52)
    def fault(self):return self.get(self.b+16)


def run(pair):
    code=(pair/'CODE.bin').read_bytes();data=(pair/'DATA.bin').read_bytes()
    manifest=json.loads((pair/'manifest.json').read_bytes());npu_image.validate(code,data,manifest)
    names={}
    for name,file in [('base','components/base-rv.elf'),('cold-rings','cold-ring-gate.elf')]:
        path=pair/file
        need(hashlib.sha256(path.read_bytes()).hexdigest()==manifest['components'][name]['sha256'],'Wrong symbols')
        names.update(npu_image.symbols(path))
    outcomes=[];machines=[]
    def fresh():
        h=Edge(code,names);machines.append(h);h.step()
        need(h.get(h.b+20)==1 and h.ready()==0 and h.cache()==[0]*6 and h.calls==[],'STOP touched rings')
        return h
    h=fresh();h.authorize();h.step()
    need(h.ready()==0 and h.calls==[] and not h.fault(),'Unbound REFRESH read registers');outcomes.append('unbound')
    for kind,idx,val in [('overlap',1,GOOD[0]+4096),('mailbox-page',0,POOL),('below-window',0,POOL-4096),
                         ('cross-window',3,GOOD[3]+4096),
                         ('wrong-count',4,512),('unaligned',2,GOOD[2]+4),('zero',1,0)]:
        h=fresh();h.bind();h.authorize();values=GOOD.copy();values[idx]=val;h.set_regs(values);h.step()
        need(len(h.calls)==12 and not h.ready() and h.cache()==[0]*6 and not h.fault(),kind)
        outcomes.append(kind)
    h=fresh();h.bind();h.put(h.s['npu_emulation_control_v2_state']+8,13);h.authorize();h.step()
    need(h.calls==[] and not h.ready() and h.cache()==[0]*6,'Wrong session nonce accepted')
    outcomes.append('wrong-session')
    h=fresh();h.bind();h.authorize()
    def split(cpu,*_):
        if len(h.calls)==6:h.put(REG+0x180,GOOD[2]+4096)
    h.u.hook_add(UC_HOOK_MEM_READ,split,begin=REG,end=REG+4095)
    h.step()
    need(len(h.calls)==12 and not h.ready() and h.cache()==[0]*6,'Torn register sample accepted')
    outcomes.append('torn-register-set')
    h=Edge(code,names);h.put(h.a,0);h.step()
    need(h.fault()==1 and h.get(h.b+20)==0 and not h.ready() and not h.calls,'Open admission acquired STOP')
    outcomes.append('open-admission')
    h=fresh();h.bind();h.authorize();h.put(h.a+20,1);h.step()
    need(not h.ready() and h.cache()[3]==(GOOD[3]&0x3fffffff|0x40000000),'Deferred IRQ signalled READY')
    outcomes.append('deferred-irq')
    h=fresh();h.bind();h.authorize();h.step()
    expected=[(v&0x3fffffff)|0x40000000 for v in GOOD[:4]]+GOOD[4:]
    need(h.ready()==1 and h.cache()==expected and h.get(SRAM+0x472c)==1,'Valid upper-edge span not cached')
    h.arm();h.step(returned=True)
    need(h.u.reg_read(R[2])==STACK+0x4000 and not h.fault() and h.u.reg_read(R[10])==0,'Bad original return')
    outcomes.append('exclusive-upper-end')
    h=fresh();h.bind();h.authorize();h.step();h.arm();h.put(REG+0x180,GOOD[2]+4096);h.step()
    need(h.fault()==1 and h.get(h.a+8)==1 and h.cache()==expected,'Changed owner escaped')
    outcomes.append('changed-after-ready')
    return dict(cases=outcomes,code=manifest['code']['sha256'],hardware=False,
                observed_gate_stack_bytes=max(h.stack_bytes for h in machines),
                nested_irq_stack_measured=False,hypothetical_drains=True,ring_descriptors_accessed=False)


if __name__=='__main__':print(json.dumps(run(Path(sys.argv[1])),indent=2))
