"""Execute the mt76 probe entry using relocated modules and explicit kernel primitives."""
from collections import Counter
import sys
from pathlib import Path

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'2026-12-03-tx5-cold-inflight'))
import cold_bus as cold
from unicorn import UC_HOOK_CODE

l,hc,g=cold.l,cold.hc,cold.g
need,rd,put=g.need,l.rd,l.put
P,MT,EP,BUF,LIFE=l.P,l.MT,hc.EP,l.BUF,l.LIFE
DMA_DEV,PPE,ALLOCATION=0x42100000,0x42200000,0x42300000


class Probe(hc.Host):
    def __init__(self,elfs,hooks,plan,identity,peer):
        super().__init__(elfs,hooks,b'')
        u=self.u;self.peer=peer;self.lifecycle=self;self.identity=identity
        self.regs={hc.SERIAL:0,hc.FLAGS:7};self.wires=[];self.sleeps=0;self.delays=0
        self.refs=Counter();self.allocated=False;self.functions=Counter();self.rx=None
        self.pin=0x1133557799bbddff
        # Remove the predecessor CLOSE fixture; let the actual setup own the
        # endpoint and expose mmio.npu. Retain only the attested loader inputs.
        for a,n in ((MT,0x10000),(P,4096),(LIFE,4096)):
            u.mem_write(a,bytes(n))
        u.mem_map(ALLOCATION,4096)
        for a,x,n in ((MT+2272,EP,8),(P,DMA_DEV,8),(LIFE,DMA_DEV,8),(P+8,l.REGMAP,8),(P+64,BUF,8),(P+72,plan[-1][0],8),
                      (P+600,self.sym['airoha_npu_wlan_init_session'][0],8),
                      (P+608,self.sym['airoha_npu_wlan_bind_endpoint_session'][0],8),
                      (P+784,LIFE,8),(LIFE+2309,1,1),(P+856,0xe000,4),(P+1120,4,4),
                      (P+1241,1,1),(P+1242,1,1),(P+1243,1,1),(P+1248,identity,8),
                      (P+1256,1,1),(P+1257,1,1),(MT+0x4000+10076,0x79900000,4)):
            put(u,a,x,n)
        for i,(a,n) in enumerate(plan):
            put(u,P+1192+8*i,a);put(u,P+1192+8*i+4,n)
        for i,(a,n) in enumerate(plan[1:5]):
            put(u,P+864+64*i,a,8);put(u,P+872+64*i,a+n-1,8)
        for name in ('mt76_npu_init','airoha_npu_wlan_init_session','airoha_npu_wlan_init_memory',
                     'airoha_npu_wlan_bind_endpoint_session','npu_linux_control_init','npu_linux_control_close',
                     'airoha_npu_wlan_session_snapshot','mt76_dma_alloc_queue'):
            p=self.sym[name][0]
            def hit(cpu,pc,width,_,name=name):self.functions[name]+=1
            u.hook_add(UC_HOOK_CODE,hit,begin=p,end=p)

    def external(self,name,args):
        u=self.u;a,b,c=args
        if self.rx and self.rx.external(name,args):return True
        if name in ('airoha_npu_get','airoha_ppe_get_dev'):
            need(a==EP,'Wrong lookup endpoint');value=P if name=='airoha_npu_get' else PPE
            self.refs[name]+=1
        elif name in ('airoha_npu_put','airoha_ppe_put_dev'):
            need(a==(P if name=='airoha_npu_put' else PPE),'Wrong released reference')
            self.refs[name]+=1;value=0
        elif name=='airoha_npu_wlan_uses_checked_dma':
            need(a==P,'Wrong checked provider');u.reg_write(l.PC,self.sym[name][0]);return True
        elif name=='wait_for_random_bytes':value=0
        elif name=='get_random_bytes':
            need(b==8 and l.STACK<=a<hc.SPTOP,'Wrong RNG destination')
            put(u,a,self.pin,8);value=0
        elif name=='__kmalloc_noprof':
            need(not self.allocated and a==12,'Unexpected legacy request allocation')
            self.allocated=True;u.mem_write(ALLOCATION,bytes(16));value=ALLOCATION
        elif name=='kfree':
            need(self.allocated and a==ALLOCATION,'Free of nonowned legacy buffer')
            self.allocated=False;value=0
        elif name=='__const_udelay':
            self.delays+=1
            need(a==0x418958 and u.reg_read(l.A[30])==self.sym['airoha_npu_wlan_cmd_with_retry'][0]+0x88
                 and self.delays<=60,'Unexpected delay or setup retry')
            value=0
        elif name=='usleep_range_state':
            need((a,b)==(1000,2000) and self.sleeps<100,'Unexpected parked poll')
            self.sleeps+=1;self.peer.tick(self.sleeps);value=0
        elif name=='get_device':
            need(a==EP,'Wrong endpoint enrollment');value=EP;self.refs[name]+=1
        elif name=='synchronize_rcu':
            need(rd(u,MT+26824,8)==P,'RCU publication absent');value=0
        else:return False
        u.reg_write(l.A[0],value);u.reg_write(l.PC,u.reg_read(l.A[30]));return True

    def reg(self,op,reg,x):
        u=self.u
        if op=='regmap_read':
            put(u,x,self.regs[reg]);return 0
        if reg==hc.SERIAL:
            n=self.regs[hc.LENGTH]
            need(self.order==[hc.ADDR,hc.LENGTH,hc.FLAGS] and self.regs[hc.ADDR]==hc.DMA and
                 n in (12,80) and self.regs[hc.FLAGS]==1 and x==self.regs[reg]+1,'Bad Linux submission')
            self.order.clear();wire=bytes(u.mem_read(BUF,n));w=g.words(wire)
            flags,reply=self.peer.wire(x,wire)
            need(flags==7 and len(reply)==n,'Firmware refused a boot command: '+repr(w[:7]))
            self.regs[hc.FLAGS]=flags;u.mem_write(BUF,reply)
            self.wires.append(dict(doorbell=x,bytes=n,header=w[0],op=w[5] if n==80 and w[1]==0 else w[1],
                                   serial=w[16] if n==80 and w[1]==0 else None,
                                   mask=g.words(reply)[11] if n==80 and w[1]==0 else None))
        else:self.order.append(reg)
        self.regs[reg]=x;return 0

    def invoke(self):
        a=self.u;start=self.sym['mt76_npu_init'][0]
        for reg,v in zip(l.A,(MT,0x20000000,0x100000,2)):a.reg_write(reg,v)
        a.reg_write(l.SP,hc.SPTOP);a.reg_write(l.A[30],l.END)
        # Guest instruction bound; caller runs under an independent wall-clock cap.
        a.emu_start(start,l.END,count=5_000_000)
        need(a.reg_read(l.PC)==l.END and a.reg_read(l.SP)==hc.SPTOP and not self.lock and not self.allocated,
             'Incomplete or unbalanced native Linux probe')
        return hc.s32(a.reg_read(l.A[0]))
