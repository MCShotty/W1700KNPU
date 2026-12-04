"""Present an unmodified RV-produced slot and payload to the selected ARM64 NAPI consumer."""
from functools import lru_cache
from hashlib import sha256
import struct
import sys
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_PROT_READ,UC_PROT_WRITE
from unicorn import arm64_const as arm
from run_pair import HERE,PRE,ROOT,get,need
sys.path.insert(0,str(HERE.parent/'2026-12-03-npu-txdone-return'))
import linux_return as lr
from linux_return import host,rd,put,A

POLL,FILL,RX=lr.POLL,lr.FILL,lr.RX
RING,ENTRIES,PAGE,SKB=lr.RING,lr.ENTRIES,lr.PAGE,lr.SKB
POOL,REGMAP,NETDEV,PROVIDER=lr.POOL,lr.REGMAP,lr.NETDEV,lr.PROVIDER
RW=UC_PROT_READ|UC_PROT_WRITE


@lru_cache(maxsize=1)
def modules():
    area=ROOT/'.local/maintenance-disk-20261204/npu-hw-start';selection=get(PRE/'TX6P5.json')
    core=host.Module(area/'publish-core-a/mt76.ko',host.CORE,selection['module']['module'],{POLL,FILL,host.ADMIT})
    p=area/'radio-hold-b/mt7996e.ko';radio=host.Module(p,host.RADIO,selection['packages']['candidate']['module'],{RX})
    ops=lr.raw_ops(p)
    need(core.funcs[POLL]==(host.CORE+0x100a8,0x558) and len(ops)>=80,'Wrong selected consumer ABI')
    return core,radio,ops


def consume(group,tail,phase,slot,page,cursor):
    core,radio,ops=modules();owned=phase in ('owner-visible','published');qnum=19+group;next_head=(tail+1)%512
    ctrl,info,extra,dma,_,_=struct.unpack('<6I',slot)
    metadata=owned or phase=='metadata-only'
    need(group in (0,1) and tail in (37,511) and phase in ('posted','early-done','metadata-only','owner-visible','published') and
         cursor==(next_head if phase=='published' else tail) and dma==0x87200000 and len(page)==100 and
         (info,extra)==((0x10011,0x42) if metadata else (0,0)) and
         ctrl==((96<<15)|(96<<1)|1 if owned else 0),'Different RV producer snapshot')
    dev=host.DEV;q=dev+13416+128*qnum;napi=dev+0x960+496*qnum
    desc=RING+tail*24;entry=ENTRIES+tail*40;doorbell=0x30d18c+16*group
    poll,size=core.funcs[POLL];fill=core.funcs[FILL][0];rx=radio.funcs[RX][0]
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);core.install(u);radio.install(u)
    for a,n in [(dev,65536),(host.STACK,16384),(RING,512*24),(ENTRIES,512*40),
                *[(a,4096) for a in (host.DRIVER,host.DMA,host.TASK,PAGE,SKB,POOL,REGMAP,NETDEV,PROVIDER)]]:
        u.mem_map(a,n,RW)
    u.mem_write(host.DRIVER,ops)
    for a,v,n in [(dev+2248,host.DRIVER,8),(dev+2280,host.DMA,8),(dev+26824,PROVIDER,8),(dev+26832+8,3,8),
                  (dev+26832+28,1,1),(dev+27244,1,1),(PROVIDER+8,REGMAP,8),(POOL+32,2,4),
                  (napi+48,NETDEV,8),(NETDEV+2496,dev,8),(host.DRIVER+64,rx,8),
                  (q+16,ENTRIES,8),(q+32,RING,8),(q+42,next_head,2),(q+44,tail,2),(q+48,512,4),(q+52,1,4),
                  (q+56,2120,4),(q+64,0x208|group,2),(q+88,dev,8),(q+96,doorbell-12,4),(q+120,POOL,8),
                  (entry,PAGE,8),(entry+16,dma,8),(entry+32,1800,2)]:
        put(u,a,v,n)
    u.mem_write(desc,slot);u.mem_write(PAGE,page);seen=[];pcs=[];last=0;reg=tail
    want=['owner','dmb oshld','info','dma sync','build skb','skb length','queue tail','consumer','rx_skb'] if owned else ['owner','refill entry']
    def mark(name):
        seen.append(name);pcs.append(last-host.CORE if last<host.RADIO else last-host.RADIO)
        need(seen==want[:len(seen)],'Unexpected native RX sequence: '+str(seen))
    def snapshot():
        return tuple(bytes(u.mem_read(addr,n)) for addr,n in ((q,128),(entry,40),(desc,24),(PAGE,100),(SKB,256)))
    before=snapshot()
    def read(vm,op,addr,n,val,_):
        need(poll<=last<poll+size and n==4 and addr in (desc,desc+4),'Unexpected descriptor access')
        mark('owner' if addr==desc else 'info')
    def write(vm,op,addr,n,val,_):
        if addr==SKB+112:
            need(n==4 and val==96 and rd(u,SKB+184)==96,'Wrong skb fill');mark('skb length')
        if addr==q+44:
            need(n==2 and val==next_head and rd(u,entry,8)==0,'Unreleased receive entry');mark('queue tail')
    def step(vm,pc,n,_):
        nonlocal last,reg
        prev,last=last,pc
        if pc==rx:
            mark('rx_skb');v=[u.reg_read(r) for r in A[:4]]
            insn=struct.unpack_from('<I',core.code,prev-host.CORE)[0]
            need(poll<=prev<poll+size and insn&0xfffffc1f==0xd63f0000 and u.reg_read(A[30])==prev+4 and
                 v[:3]==[dev,qnum,SKB] and host.STACK<=v[3]<host.STACK+0x4000 and rd(u,v[3])==info and
                 rd(u,SKB+112)==rd(u,SKB+184)==96 and rd(u,SKB+192,8)==rd(u,SKB+200,8)==PAGE and
                 bytes(u.mem_read(PAGE,100))==page,'Uncorrelated actual radio callback')
            u.emu_stop();return
        if pc==fill:
            mark('refill entry');need([u.reg_read(r) for r in A[:2]]==[dev,q],'Wrong empty queue');u.emu_stop();return
        need(any(a<=pc<a+s for a,s in core.funcs.values()),'Execution outside selected consumer: '+hex(pc))
        if poll<=pc<poll+size and bytes(u.mem_read(pc,4))==bytes.fromhex('bf3103d5'):mark('dmb oshld')
        if pc not in core.reloc:return
        kind,name=core.reloc[pc];need(kind in (282,283),'Unexpected data relocation '+name)
        ret=pc+4 if kind==283 else u.reg_read(A[30])
        if kind==283:u.reg_write(A[30],ret)
        if name in core.funcs:u.reg_write(lr.PC,core.funcs[name][0]);return
        a,b,c,e=[u.reg_read(v) for v in A[:4]];out=0
        if name=='__dma_sync_single_for_cpu':
            need((a,b,c,e)==(host.DMA,dma,1800,2),'Wrong streaming DMA sync');mark('dma sync')
        elif name=='napi_build_skb':
            need((a,b)==(PAGE,2120),'Wrong posted RX page');mark('build skb')
            put(u,SKB+188,1800);put(u,SKB+192,PAGE,8);put(u,SKB+200,PAGE,8);out=SKB
        elif name=='regmap_write':
            need((a,b,c)==(REGMAP,doorbell,next_head) and reg==tail and rd(u,q+44,2)==next_head,'Wrong consumer update')
            mark('consumer');reg=c
        else:raise ValueError('Unmodeled native RX service: '+name)
        u.reg_write(A[0],out);u.reg_write(lr.PC,ret)
    u.hook_add(UC_HOOK_CODE,step);u.hook_add(UC_HOOK_MEM_READ,read,begin=RING,end=RING+512*24-1)
    u.hook_add(UC_HOOK_MEM_WRITE,write,begin=q,end=q+127);u.hook_add(UC_HOOK_MEM_WRITE,write,begin=SKB,end=SKB+255)
    u.reg_write(A[0],napi);u.reg_write(A[1],1);u.reg_write(A[30],host.END)
    u.reg_write(lr.SP,host.STACK+0x3f00);u.reg_write(arm.UC_ARM64_REG_SP_EL0,host.TASK)
    u.emu_start(poll,host.END,count=8000)
    need(seen==want and u.reg_read(lr.PC)==(rx if owned else fill) and bytes(u.mem_read(desc,24))==slot and
         bytes(u.mem_read(PAGE,100))==page and
         (rd(u,q+52)==0 and rd(u,entry,8)==0 and reg==next_head if owned else snapshot()==before and reg==tail),
         'Incomplete native RX handoff')
    return dict(group=group,qid=qnum,phase=phase,head=tail,cursor=cursor,consumer=reg,queued=rd(u,q+52),
                descriptor=sha256(slot).hexdigest(),page=sha256(page).hexdigest(),order=seen,code_offsets=pcs,irq_injected=False)
