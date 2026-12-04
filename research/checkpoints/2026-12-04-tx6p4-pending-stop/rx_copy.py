"""Continue the RX producer through the selected copy guard, descriptor owner and final index store."""
import argparse
from functools import partial
from hashlib import sha256
import json
import struct
from types import SimpleNamespace
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
from unicorn import riscv_const as rv
from rx_publication import CODE,HERE,MMIO,PAYLOAD,R,RINGS,RW,STACK,STATS,STOP,WRITER,images,put,rd,require,trial
from test_gdma_copy_guard import CompletionDevice


def finish(u,code,group,head,*,early,capture=None):
    buf=0x47200000;slot=RINGS[group]+24*head;idx=MMIO+0x188+16*group
    frame=bytes.fromhex('02000000000202000000000188b5')+bytes(range(82))
    for addr in (buf,PAYLOAD):u.mem_map(addr,4096,RW)
    u.mem_write(PAYLOAD,frame);u.mem_write(buf,bytes([0xa5])*100);before=bytes(u.mem_read(slot,24))
    def snapshot(phase):
        if capture:
            capture(phase,bytes(u.mem_read(slot,24)),bytes(u.mem_read(buf,100)),rd(u,idx))
    snapshot('posted')
    h=SimpleNamespace(cpu=u,put32=lambda a,v:put(u,a,v),get32=lambda a:rd(u,a),pause_on_launch=False,fault_on_launch=False)
    dev=CompletionDevice(h,channel=3,early_done=early,idle_at=5)
    events=[];order=[];calls=[];paused=False
    def instructions(vm,pc,n,_):
        if pc in (WRITER,CODE+0x53a6):calls.append(pc)
        if events and n==4 and bytes(vm.mem_read(pc,4))==bytes.fromhex('0f00f00f'):
            order.append('fence')
            if capture:
                require(len(events) in (2,3),'Unexpected publication fence')
                snapshot('metadata-only' if len(events)==2 else 'owner-visible')
        if pc==CODE+0x4212:
            require(code[0x4212:0x4216]==bytes.fromhex('732540f1'),'Unexpected hart-ID source')
            vm.reg_write(R[10],3);vm.reg_write(rv.UC_RISCV_REG_PC,pc+4)
        if early and not paused and dev.post_reads and dev.control&2 and dev.events[-1]==('read',56,dev.control):
            vm.emu_stop()
    def watch(vm,op,a,n,v,_):
        if RINGS[0]<=a<RINGS[0]+512*24 or RINGS[1]<=a<RINGS[1]+512*24:
            if op!=UC_MEM_WRITE:return
            require(a in (slot,slot+4,slot+8),'Different descriptor modified')
        else:require(a==idx and op==UC_MEM_WRITE,'Unexpected queue or interrupt access')
        require(n==4 and dev.finished and dev.copies==1 and not(dev.control&2 or dev.done&8)
                and bytes(vm.mem_read(buf,100))==frame+bytes([0xa5])*4,'Published before copy and acknowledgement')
        events.append([vm.reg_read(rv.UC_RISCV_REG_PC),a-(idx if a==idx else slot),v,'index' if a==idx else 'descriptor'])
        order.append('index' if a==idx else {0:'owner',4:'info',8:'extra'}[a-slot])
    u.hook_add(UC_HOOK_CODE,instructions)
    for a,n in [(MMIO,4096),*[(p,512*24) for p in RINGS]]:
        u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,watch,begin=a,end=a+n-1)
    u.emu_start(WRITER,STOP,count=10000)
    if early:
        pc=u.reg_read(rv.UC_RISCV_REG_PC)
        require(pc!=STOP and calls==[WRITER,CODE+0x53a6] and dev.launches==1 and dev.post_reads==1 and
                dev.control&2 and dev.done&8 and not dev.finished and not dev.copies and not events and
                bytes(u.mem_read(buf,100))==bytes([0xa5])*100 and bytes(u.mem_read(slot,24))==before and
                rd(u,idx)==head,'Early DONE escaped before modeled visibility')
        snapshot('early-done');paused=True;u.emu_start(pc,STOP,count=10000)
    after=bytes(u.mem_read(slot,24));owner=int.from_bytes(after[:4],'little');next_head=(head+1)%512
    require(calls==[WRITER,CODE+0x53a6] and u.reg_read(rv.UC_RISCV_REG_PC)==STOP and u.reg_read(R[10])==0
            and u.reg_read(R[2])==STACK+4096 and u.reg_read(rv.UC_RISCV_REG_MSTATUS)&8 and
            (dev.source,dev.destination,dev.length,dev.launches,dev.copies)==(0x87000000,0x87200000,96,1,1)
            and dev.post_reads==5 and not dev.irq_enabled_accesses and not dev.overwrote_busy and
            [e[1::2] for e in events]==[[8,'descriptor'],[4,'descriptor'],[0,'descriptor'],[0,'index']]
            and owner==((96<<15)|(96<<1)|1) and struct.unpack_from('<II',after,4)==(0x10011,0x42)
            and before[4:12]==bytes(8) and after[12:]==before[12:] and
            rd(u,idx)==next_head==events[-1][2] and rd(u,STATS+8192+0x38)==1,'Incomplete RX publication')
    state=struct.pack('<32I',*[u.reg_read(reg) for reg in R[1:]],u.reg_read(rv.UC_RISCV_REG_MSTATUS))
    snapshot('published')
    return dict(group=group,head=head,next=next_head,early_done=early,held_before_visible=paused,copy=dev.summary(),
                payload_bytes=len(frame),payload=sha256(frame).hexdigest(),owner=owner,order=events,publication=order,
                returned_registers_descriptor=sha256(state+after).hexdigest(),physical=False)


def run():
    code,data,identity=images()
    cases=[trial(code,data,g,h,False,False,partial(finish,early=e)) for g in (0,1) for h in (37,511) for e in (False,True)]
    return dict(**identity,cases=cases,real_descriptor_and_cursor=True,modeled_copy_engine=True,
                device_irq_observed=False,drain_witness=False)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args()
    s=json.dumps(run(),sort_keys=True,indent=2)+'\n'
    if a.write:(HERE/'RX_COPY.json').write_text(s)
    else:print(s,end='')
