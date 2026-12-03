"""Run mt76 -> provider -> coherent mailbox -> checked RV32 CLOSE without a router."""
import argparse
from collections import Counter
import json
from pathlib import Path
import tempfile

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE

import checkpoint_peer as fw
import linked as l
from linked import A, PC, SP, P, MT, LIFE, OWNER, BUF, STACK, TASK, REGMAP, WORK, SERV, END, put, rd

g = l.g
need = g.need
CTRL, JOURNAL, EP = P+1304, OWNER+216, 0x42000000
ERR, INFLIGHT = OWNER+34048, OWNER+34052
ADDR, LENGTH, SERIAL, FLAGS = range(0x30c030,0x30c040,4)
DMA = 0x83000000
SPTOP = STACK+0xf000
RESET = WORK+0x1000
ram = [(P,0x1000),(MT,0x10000),(LIFE,0x1000),(OWNER,0x10000),(BUF,0x1000),
       (STACK,0x10000),(TASK,0x1000),(REGMAP,0x1000),(WORK,0x2000)]
s32 = lambda x: (x & 0xffffffff) - (1<<32 if x & (1<<31) else 0)


class Host:
    def __init__(self, elfs, hooks, plan):
        self.u=u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
        self.sym = {}
        for path in elfs: self.sym.update(l.install(u,path))
        with l.WIFI.open('rb') as f:
            e=l.ELFFile(f);sy=e.get_section_by_name('.symtab');rels=e.get_section_by_name('.rela.text')
            own=sy.get_symbol_by_name('mt7996_cleanup_device')[0]
            offs=sorted(r['r_offset'] for r in rels.iter_relocations() if r['r_info_type']==283 and
                  own['st_value']<=r['r_offset']<own['st_value']+own['st_size'] and
                  sy.get_symbol(r['r_info_sym']).name=='mt76_npu_rro_close')
            calls=[self.sym['mt7996_cleanup_device'][0]+off-own['st_value'] for off in offs]
        with elfs[2].open('rb') as f:
            sy=l.ELFFile(f).get_section_by_name('.symtab')
            self.retained=sy.get_symbol_by_name('mt7996_npu_rro_retained')[0]['st_value']
        def branch(pc,opcode):
            word=rd(u,pc);need(word>>26==opcode,'Wrong linked branch encoding')
            delta=word&0x3ffffff
            return pc+4*(delta-(1<<26) if delta&(1<<25) else delta)
        need(len(calls)==2 and all(branch(c,0x25)==self.sym['mt76_npu_rro_close'][0] and
             branch(c-8,0x25)==self.sym['mt7996_npu_rro_reset_close'][0] for c in calls),'Unexpected cleanup callees')
        fn,size=self.sym['mt7996_cleanup_device']
        def gate(start,target):
            w=rd(u,start+8);d=(w>>5)&0x3fff
            return (bytes(u.mem_read(start,8))==bytes.fromhex('802e409100684c39') and
                    w>>24==0x37 and start+8+4*(d-0x4000 if d&0x2000 else d)==target)
        start2,=(pc for pc in range(fn,fn+size-8,4) if gate(pc,calls[1]-12))
        need(bytes(u.mem_read(calls[0]-24,8))==bytes.fromhex('802e409100684c39'),'No no-DMA owner gate')
        self.blocks=[(calls[0]-24,branch(calls[0]+4,5)),(start2,branch(calls[1]+4,5))]
        self.close_rc=[]
        for call in calls:
            u.hook_add(UC_HOOK_CODE,lambda vm,*_:self.close_rc.append(s32(vm.reg_read(A[0]))),begin=call+4,end=call+4)
        for a,n in ram: u.mem_map(a,n)
        u.mem_map(SERV,0x10000);u.mem_map(END,0x1000)
        for addr,val,n in [(MT+26824,P,8),(MT+2272,EP,8),(P+664,self.sym['airoha_npu_wlan_rro_close_session'][0],8),
                           (P+1242,1,1),(P+784,LIFE,8),(LIFE+2256,EP,8),(LIFE+2312,OWNER,8),
                           (P+8,REGMAP,8),(P+64,BUF,8),(P+72,DMA,8)]:
            put(u,addr,val,n)
        self.plan=plan;self.lifecycle=None;self.live_wire=None
        self.regs={SERIAL:0,FLAGS:7}
        self.lock=[];self.traffic=Counter();self.order=[];self.failure=None;self.expected=None
        self.peer=None;self.case=None;self.doorbell=0;self.readbacks=0;self.close_calls=Counter();self.sequence=None
        names={a:n for n,a in hooks.items()}
        def external(cpu,addr,size,_):
            x=[cpu.reg_read(r) for r in A[:3]]; n=names[addr];a,b,c=x
            if self.lifecycle and self.lifecycle.external(n,x):return
            if n=='__mutex_init': ret=0
            elif n=='mutex_lock':
                need(a not in self.lock and a in (MT+2200,P+1264,CTRL,MT+26992,MT+26936),'Unexpected or recursive Linux mutex')
                self.lock.append(a);ret=0
            elif n=='mutex_unlock':
                need(self.lock.pop()==a,'Unbalanced Linux mutex');ret=0
            elif n in ('memset','memcpy','memcmp','memmove'):
                need(c<=65536,'Unexpected kernel copy size')
                if n=='memcmp':ret=int(bytes(cpu.mem_read(a,c))!=bytes(cpu.mem_read(b,c)))
                else:
                    data=bytes([b&255])*c if n=='memset' else bytes(cpu.mem_read(b,c))
                    if c: cpu.mem_write(a,data)
                    ret=a
            elif n=='__local_bh_enable_ip':
                need(b==512 and rd(cpu,TASK+16)==512 and rd(cpu,P+24)==0,'Bad BH or spinlock release')
                put(cpu,TASK+16,0);ret=0
            elif n=='ktime_get':ret=1
            elif n in ('cancel_work_sync','synchronize_rcu'):
                need(not self.lock and rd(cpu,RESET+108,1)==1 and not rd(cpu,RESET+72),
                     'Reset worker was not closed before the modeled CPU joins')
                self.close_calls[n]+=1;ret=0
            elif n in ('regmap_read','regmap_write'):
                need(a==REGMAP and b in (ADDR,LENGTH,SERIAL,FLAGS) and
                     rd(cpu,P+24)==1 and rd(cpu,TASK+16)==512,'Wrong coherent transport register or lock')
                ret=self.reg(n,b,c)
            else:raise ValueError('Unmodeled kernel service: '+n)
            cpu.reg_write(A[0],ret&((1<<64)-1));cpu.reg_write(PC,cpu.reg_read(A[30]))
        u.hook_add(UC_HOOK_CODE,external,begin=SERV,end=SERV+0xffff)
        for n in ('mt7996_npu_rro_reset_close','mt76_npu_rro_close','airoha_npu_wlan_rro_close_session','npu_rro_retirement_begin',
                  'npu_linux_control_rro_exchange','npu_rro_client_complete','__airoha_npu_send_msg'):
            addr=self.sym[n][0]
            def hit(cpu,address,size,_,name=n):
                if self.case: self.close_calls[name]+=1
            u.hook_add(UC_HOOK_CODE,hit,begin=addr,end=addr)
        u.reg_write(l.ar.UC_ARM64_REG_SP_EL0,TASK)

    def call(self,n,*args):
        u=self.u
        for r,x in zip(A,args):u.reg_write(r,x)
        u.reg_write(SP,SPTOP);u.reg_write(A[30],END)
        u.emu_start(self.sym[n][0],END,timeout=120_000_000 if self.live_wire else 8_000_000,count=4_000_000)
        need(u.reg_read(PC)==END and u.reg_read(SP)==SPTOP and not self.lock,'Incomplete ARM call: '+n)
        return s32(u.reg_read(A[0]))

    def reg(self,op,reg,val):
        u=self.u
        if op=='regmap_read':
            if self.case=='reply-lost' and reg==FLAGS and self.doorbell:return -5
            put(u,val,self.regs[reg])
            if self.case and reg==FLAGS: self.readbacks+=1
            return 0
        if self.case=='pre-doorbell-error' and reg==ADDR:return -5
        if reg==SERIAL:
            need(self.order==[ADDR,LENGTH,FLAGS] and self.regs[ADDR]==DMA and self.regs[LENGTH] in (80,256)
                 and self.regs[FLAGS]&1 and val==self.regs[SERIAL]+1,'Bad mailbox submission')
            self.order=[]
            wire=bytes(u.mem_read(BUF,self.regs[LENGTH]));w=list(g.words(wire));self.traffic[len(wire)]+=1
            if self.case:
                expected_locks=[MT+2200]+([MT+26992] if self.lifecycle else [])+[P+1264,CTRL]
                need(self.lock==expected_locks and w[6]==8,'CLOSE did not come through both owners')
                self.doorbell+=1;self.sequence=w[5];reply=self.peer.send(wire,changed_boot=self.case=='peer-boot-changed')
                if self.case=='stale-reply':
                    reply=reply[:20]+fw.pack(w[5]-1)+reply[24:]
            elif len(wire)==256:
                need(self.expected is not None and wire==self.expected[0],'ARM emitted a different RRO initializer')
                reply=self.live_wire(wire) if self.live_wire else self.expected[1]
                need(reply==self.expected[1],'Live RRO reply differs from the verified initializer')
                self.expected=None
            elif self.live_wire:
                reply=self.live_wire(wire)
            elif w[1]==0:
                # Early control responses and 17 cold-command echoes model the already-verified cold prefix.
                need(w[5]==w[16]-1 and 0<=w[5]<4,'Unexpected V2 prefix')
                w[2]=0x3252514e;w[6]=1;w[10]=39;w[11]=255 if w[5]==3 else 0;w[17:19]=g.words(self.plan)[4:6]
                reply=fw.pack(*w)
            else:
                need(w[1]==1 and w[11]==0x1f,'Unexpected cold command')
                w[2]=0x3252434e;reply=fw.pack(*w)
            u.mem_write(BUF,reply);self.regs[FLAGS]=7
        else:
            self.order.append(reg)
        self.regs[reg]=val
        return 0

    def initialize(self,rows,blob,*,through=291):
        u=self.u;p=g.words(self.plan);u.mem_write(OWNER,self.plan)
        need(through in (26,291),'Unrecognized initialization boundary')
        need(self.call('npu_linux_control_init',CTRL,P,*p[6:8])==0,'control init')
        for i in range(4):
            result=self.call('npu_linux_control_exchange',CTRL,i)
            need(result==0,f'V2 {i} failed: {result}')
        spans=list(zip(p[10:40:2],p[11:40:2]))
        cmds=[(0x100,p[52]),(0x101,p[53])]+[(0x102+i,d) for i,(d,_) in enumerate(spans[:8])]
        cmds+=[(0x110,spans[-1][0])]+[(0x10a+i,d) for i,(d,_) in enumerate(spans[8:14])]
        for api,d in cmds:
            u.mem_write(WORK,fw.pack(0x1f,api,d))
            result=self.call('npu_linux_control_cold_exchange',CTRL,WORK,WORK+16)
            need(result==0 and rd(u,WORK+16)==d,f'Cold {api:#x}: {result}')
        for (seq,op,ordinal,wire,journal,_),cache in zip(g.frames(blob),rows,strict=True):
            m=WORK+512;t=WORK+1024;c=WORK+1056;w=g.words(wire)
            u.mem_write(WORK,wire)
            need(self.call('npu_rro_wire_decode',m,WORK,256,0)==0,'ARM cannot decode actual caller')
            if op==1: result=self.call('npu_rro_open',JOURNAL,OWNER)
            elif op==2:
                u.mem_write(c,fw.pack(*w[19:26]))
                result=self.call('npu_rro_enroll',JOURNAL,OWNER,c)
                slot=OWNER+30696+24*ordinal
                put(u,slot,w[22]+(w[23]<<32),8);put(u,slot+8,w[24]+(w[25]<<32),8);put(u,slot+16,w[21])
            elif op==3:
                result=self.call('npu_rro_publish_begin',JOURNAL,OWNER,ordinal,t,c)
                need(result==0 and rd(u,t)==w[19] and bytes(u.mem_read(c,20))==wire[80:100],'Bad publish command')
                result=self.call('npu_rro_publish_complete',JOURNAL,OWNER,ordinal,rd(u,t),0)
            else:
                need(op==4,'Unexpected initializer operation')
                result=self.call('npu_rro_hardware_begin',JOURNAL,OWNER)
            need(result==0 and bytes(u.mem_read(JOURNAL,30356))==journal,'ARM journal disagrees at '+str(seq))
            self.expected=cache
            result=self.call('npu_linux_control_rro_exchange',CTRL,m,t)
            need(result==0 and rd(u,t)==seq and self.expected is None,'ARM RRO exchange failed at '+str(seq))
            if seq==through:break
        need(seq==through and self.traffic=={80:21,256:through-21},'Incomplete host initialization')

    def save(self):
        need(rd(self.u,self.retained,8)==rd(self.u,self.retained+8,8)==self.retained,'Retained list not initially empty')
        return [bytes(self.u.mem_read(a,n)) for a,n in ram],dict(self.regs)

    def restore(self,state):
        for (a,_),v in zip(ram,state[0]): self.u.mem_write(a,v)
        self.regs=dict(state[1]);self.order=[];self.doorbell=self.readbacks=0;self.close_calls.clear()
        put(self.u,self.retained,self.retained,8);put(self.u,self.retained+8,self.retained,8)
        self.close_rc=[];self.sequence=None

    def teardown(self,entry):
        u=self.u;u.reg_write(A[20],MT);u.reg_write(SP,SPTOP)
        start,join=self.blocks[entry-1]
        u.emu_start(start,join,timeout=8_000_000,count=4_000_000)
        need(u.reg_read(PC)==join and u.reg_read(SP)==SPTOP and not self.lock and
             rd(u,TASK+16)==rd(u,MT+43728)==rd(u,RESET+72)==0,'Unjoined CPU locks in teardown')
        return self.close_rc[-1]

    def scenario(self,case,state,journal,broker,teardown=0):
        self.restore(state);self.case=case;self.peer=fw.Firmware(self.plan,broker);u=self.u
        if case=='prior-owner-error':put(u,ERR,(-12)&0xffffffff)
        elif case=='prior-session-error':put(u,P+1468,(-110)&0xffffffff)
        elif case=='busy':put(u,INFLIGHT,1,1)
        elif case=='endpoint-mismatch':put(u,LIFE+2256,EP+16,8)
        elif case=='no-owner':put(u,LIFE+2312,0,8)
        elif case=='no-provider':put(u,MT+26824,0,8)
        elif case=='unchecked-pair':put(u,P+1242,0,1)
        elif case=='local-ticket-only':
            need(self.call('npu_rro_retirement_begin',JOURNAL,OWNER,1,WORK)==0,'Local ticket fixture')
        retained=bytes(u.mem_read(OWNER+216+30356, 34048-216-30356))
        need(sum(rd(u,OWNER+30696+i*24,8)!=0 and rd(u,OWNER+30704+i*24,8)!=0 for i in range(139))==139,
             'Incomplete retained allocation fixture')
        if teardown:
            put(u,MT+0xb000+794,1,1);put(u,MT+43736,RESET,8)
            # Two pending records and an existing held record, with ordinary list_head linkage.
            links={RESET+40:(RESET+256,RESET+320),RESET+256:(RESET+320,RESET+40),
                   RESET+320:(RESET+40,RESET+256),RESET+56:(RESET+384,RESET+384),
                   RESET+384:(RESET+56,RESET+56)}
            for a,(n,p) in links.items():put(u,a,n,8);put(u,a+8,p,8)
            self.call('mt7996_npu_rro_reset_close',MT)
            self.call('mt7996_npu_rro_reset_join',MT)
        close=(lambda:self.teardown(teardown)) if teardown else lambda:self.call('mt76_npu_rro_close',MT)
        first=close();first_j=bytes(u.mem_read(JOURNAL,30356))
        second=close();second_j=bytes(u.mem_read(JOURNAL,30356))
        if teardown:
            for a,(n,p) in {RESET+40:(RESET+40,RESET+40),RESET+56:(RESET+384,RESET+320),
                 RESET+384:(RESET+256,RESET+56),RESET+256:(RESET+320,RESET+384),
                 RESET+320:(RESET+56,RESET+256),self.retained:(RESET+24,RESET+24),
                 RESET+24:(self.retained,self.retained)}.items():
                need(rd(u,a,8)==n and rd(u,a+8,8)==p,'Lost or requeued reset ownership')
            need(rd(u,RESET+108,1)==rd(u,RESET+111,1)==rd(u,MT+43744,1)==1 and
                 rd(u,RESET+110,1)==1 and len(self.close_rc)==2 and self.close_calls['cancel_work_sync']==
                 self.close_calls['synchronize_rcu']==1,'Missing modeled radio CPU join or retained owner')
        fwj=self.peer.journal()
        need(first_j==second_j and retained==bytes(u.mem_read(OWNER+216+30356,len(retained))),
             'Duplicate CLOSE changed retained ownership')
        need(self.close_calls['mt76_npu_rro_close']==2 and self.close_calls['airoha_npu_wlan_rro_close_session']==
             (0 if case=='no-provider' else 2),'Wrong production caller')
        control=case in ('no-owner','no-provider','endpoint-mismatch','unchecked-pair')
        if control: need(first_j==journal,'Guard changed the owner')
        else:
            fields=g.words(first_j[:60])
            need(fields[2]==3 and fields[3:7]==(139,129,130,1) and fields[7]==fields[5]
                 and fields[8]==1 and not any(fields[9:]),f'{case}: bad retirement {fields}')
        if self.peer.calls and case!='peer-boot-changed':
            need(self.doorbell==self.peer.calls==1 and self.peer.retirements==1 and
                 g.words(fwj[:60])[2:]==g.words(first_j[:60])[2:] and fwj[60:]==first_j[60:],
                 'Firmware and host retirement tickets or extents diverged')
        else: need(fwj==journal,'Remote state changed without delivery')
        return dict(case=case,entry=('mt76-close','mt7996-without-queue-ops','mt7996-after-dma-cleanup')[teardown],
                    first=first,second=second,deliveries=self.doorbell,completed_status_reads=self.readbacks,
                    wire_sequence=self.sequence,owner_ack_slot=rd(u,OWNER+34056),
                    local_phase=g.words(first_j[:12])[2],remote_phase=g.words(fwj[:12])[2],
                    linux_calls=dict(self.close_calls),firmware_retirement_calls=self.peer.retirements,
                    retained_extents=139,joined=False,drains=0)

CASES=('normal','pre-doorbell-error','reply-lost','stale-reply','peer-boot-changed','prior-owner-error',
       'prior-session-error','busy','local-ticket-only','endpoint-mismatch','no-owner','no-provider','unchecked-pair')


def run(provider,pin):
    plan,journal,broker,rows=fw.live()
    with tempfile.TemporaryDirectory() as folder:
        elfs,hooks=l.make(Path(folder),provider,pin);host=Host(elfs,hooks,plan)
        host.initialize(rows,g.source_trace());saved=host.save()
        return [host.scenario(c,saved,journal,broker) for c in CASES]+[
                host.scenario(c,saved,journal,broker,k) for k in (1,2) for c in CASES[:5]]


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--provider',type=Path,default=l.PROVIDER);p.add_argument('--sha256',default=l.PROVIDER_PIN)
    a=p.parse_args()
    print(json.dumps(run(a.provider,a.sha256),indent=2))
