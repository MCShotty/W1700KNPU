"""Run native mt7996 RX0/RX1 installation on the existing, bound probe owner."""
from collections import Counter
import ctypes
import struct

from probe_arm import DMA_DEV, EP, LIFE, MT, P, hc, l, g, need, put, rd
from unicorn import UC_HOOK_MEM_WRITE

NET,BUS,DRV,POOL,NAME=0x44200000,0x44300000,0x44400000,0x44500000,0x44600000
N=512;STRIDE=24


class AttachedRx:
    def __init__(self,host,peer):
        self.arm=host;self.cpu=u=host.u;self.fw=peer.h;self.backing=[];self.rings=[]
        self.counts=Counter();self.i=None
        need(rd(u,MT+26824,8)==P and rd(u,MT+2280,8)==DMA_DEV and rd(u,LIFE+2256,8)==EP and
             rd(u,LIFE+2292,1)==1 and not rd(u,LIFE+2248),'No fresh native bound owner')
        for p in (NET,BUS,DRV,POOL,NAME):u.mem_map(p,4096)
        for a,v,n in ((MT+2240,BUS,8),(MT+2248,DRV,8),(DRV,0x100,4),(MT+2376,NET,8),
                      (MT+26736,0x4f000000,8),(P+528,70,4),(P+532,71,4)):
            put(u,a,v,n)
        for offset,sym in ((712,'queue_addr_get'),(752,'irq_read_checked'),(760,'irq_ack_checked'),
                           (768,'irq_arm_checked'),(776,'irq_mask_checked')):
            put(u,P+offset,host.sym['airoha_npu_wlan_'+sym][0],8)
        self.regs=[];self.posts=[];self.frags=0

    def share(self,cpu,dma,n):
        backing=ctypes.create_string_buffer(n);self.backing.append(backing)
        self.cpu.mem_map_ptr(cpu,n,3,ctypes.addressof(backing))
        self.fw.cpu.mem_map_ptr(g.alias(dma),n,3,ctypes.addressof(backing))

    def external(self,name,args):
        arm=self.arm;u=self.cpu;v=[u.reg_read(x) for x in l.A[:7]]
        a,b,c=v[:3]
        if name=='mt76_npu_rx_queue_init':
            i=len(self.rings)
            need(i in (0,1) and a==MT and b==MT+13416+(19+i)*128,'Wrong native RX queue')
            self.i=i;self.q=b;self.napi=MT+0x960+(19+i)*496
            self.base=0x30d180+16*i;self.dma=0x83e00000+i*0x10000
            self.desc=0x48000000+i*0x10000;self.entry=0x48200000+i*0x10000
            self.page=0x50000000+i*0x400000;self.pdma=0x87000000+i*0x400000
            self.meta=((self.page+0x8000000000)>>12<<6)-0x140000000
            self.frags=0;self.regs=[];self.posts=[]
            need(not any(u.mem_read(self.q,128)) and not self.fw.get32(0x1e900000+self.base),'RX state was preinstalled')
            u.reg_write(l.PC,arm.sym[name][0]);return True
        if self.i is None:return False
        if name=='airoha_npu_wlan_alloc_queue_mem':
            need(v==[P,EP,DMA_DEV,N,STRIDE,40,0] and arm.lock==[MT+2200,MT+26992],
                 'Wrong retained RX allocation caller')
            u.reg_write(l.PC,arm.sym[name][0]);return True
        if name in ('mutex_lock','mutex_unlock') and a==NET+0x970:
            if name=='mutex_lock':need(a not in arm.lock,'Netdev lock repeated');arm.lock.append(a)
            else:need(arm.lock.pop()==a,'Netdev lock mismatch')
            answer=0
        elif name=='__kvmalloc_node_noprof':
            need(a==N*40,'Incorrect entry array size');u.mem_map(self.entry,N*40,3);answer=self.entry
        elif name=='dma_alloc_attrs':
            need((a,b)==(DMA_DEV,N*STRIDE) and l.STACK<=c<hc.SPTOP and not self.regs,'Wrong allocation')
            self.share(self.desc,self.dma,b);put(u,c,self.dma,8);answer=self.desc
            def posted(cpu,_,address,size,value,__):
                index,field=divmod(address-self.desc,STRIDE)
                start,length=arm.sym['mt76_npu_fill_rx_queue']
                need(start<=cpu.reg_read(l.PC)<start+length and len(self.regs)==5,'Non-refill ring write')
                if field==12:
                    need(size==4 and index==len(self.posts) and value==self.pdma+4096*index,'Bad page posting')
                    self.posts.append(value)
            u.hook_add(UC_HOOK_MEM_WRITE,posted,begin=self.desc,end=self.desc+b-1)
        elif name=='page_pool_create':
            need(l.STACK<=a<hc.SPTOP and rd(u,a+16,8)==DMA_DEV and rd(u,a+24,8)==self.napi and
                 rd(u,a+36)==4096,'Wrong RX page-pool parameters')
            self.share(self.page,self.pdma,N*4096);u.mem_map(self.meta,N*64,3);answer=POOL+self.i*64
        elif name in ('regmap_write','regmap_read') and self.base<=b<self.base+16:
            addr=0x1e900000+b
            if name=='regmap_write':
                if b==self.base:
                    need(rd(u,self.q+104,8)==c==self.dma and rd(u,LIFE+2248)==self.i+1 and
                         bytes(u.mem_read(LIFE+320+40*self.i,40))==struct.pack('<5Q',self.desc,self.dma,
                               self.entry,N*STRIDE,N*40),'Unowned base publication')
                x=c;self.fw.put32(addr,x)
            else:
                x=self.fw.get32(addr);put(u,c,x)
            self.regs.append((name,b,x));answer=0
        elif name=='devm_kasprintf':
            need(a==EP and v[3]==self.i,'Wrong IRQ label');answer=NAME+32*self.i
            u.mem_write(answer,f'mt76-npu.{self.i}'.encode()+b'\0')
        elif name=='netif_napi_add_weight_locked':
            need(v[:4]==[NET,self.napi,arm.sym['mt76_npu_rx_poll'][0],64],'Wrong NAPI poll');answer=0
        elif name=='devm_request_threaded_irq':
            need(v==[EP,70+self.i,arm.sym['mt76_npu_irq_handler'][0],0,0x280000,NAME+32*self.i,self.q],
                 'Wrong masked RX IRQ');answer=0
        elif name=='page_pool_alloc_frag':
            need(a==POOL+self.i*64 and c==2120 and self.frags<N-1,'Wrong page allocation')
            k=self.frags;self.frags+=1;answer=self.meta+64*k
            put(u,b,0);put(u,answer+32,self.pdma+4096*k,8)
        elif name=='napi_enable':
            from ring_contract import expected_writes
            need(a==self.napi and self.regs==expected_writes('rx',self.i,N,self.dma) and
                 self.frags==len(self.posts)==N-1,'Incomplete RX installation')
            installed=self.fw.get32(0x1e900000+self.base)
            actual=bytes(self.fw.cpu.mem_read(g.alias(installed),N*STRIDE))
            expected=b''.join(struct.pack('<6I',0,0,0,p,0,0) for p in self.posts)+bytes(STRIDE)
            need(actual==expected==bytes(u.mem_read(self.desc,len(expected))),'Linux/RV descriptor views differ')
            for x,y in ((self.desc+511*STRIDE,g.alias(installed)+511*STRIDE),(self.page+72,g.alias(self.posts[0])+72)):
                need(rd(u,x,1)==self.fw.cpu.mem_read(y,1)[0]==0,'Dirty canary')
                put(u,x,0xa5,1);need(self.fw.cpu.mem_read(y,1)[0]==0xa5,'Linux store not shared')
                self.fw.cpu.mem_write(y,b'\x3c');need(rd(u,x,1)==0x3c,'RV32 store not shared');put(u,x,0,1)
            self.rings.append(dict(qid=19+self.i,dma=installed,register=self.base,posted=len(self.posts),
                                   first_page=self.posts[0],last_page=self.posts[-1],shared_canaries=True))
            answer=0
        else:return False
        self.counts[name]+=1
        u.reg_write(l.A[0],answer);u.reg_write(l.PC,u.reg_read(l.A[30]));return True


def run(arm,peer):
    rx=AttachedRx(arm,peer)
    arm.rx=rx
    arm.call('mt76_dma_attach',MT)
    need(arm.call('mt7996_npu_rx_queues_init',MT)==0 and len(rx.rings)==2 and rd(arm.u,LIFE+2248)==2,
         'Native radio RX pair did not install')
    pc=peer.h.cpu.reg_read(peer.rvpc)
    need(pc==peer.gate['w1700k_cold_ring_irq_window'] and peer.h.run(pc,[pc])==pc and
         peer.h.get32(0x3e90472c)==0 and peer.h.get32(0x3e904708)==0 and
         g.j.words(peer.h.cpu,g.j.STATE+20,8)==[1]*8 and g.j.words(peer.h.cpu,g.j.STATE+52,13)==[0]*13,
         'Queue installation advanced an unarmed worker')
    return dict(rings=rx.rings,retained_queues=rd(arm.u,LIFE+2248),kernel=dict(rx.counts),physical_drains=0)
