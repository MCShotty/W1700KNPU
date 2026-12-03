"""Interrupt real tx5 radio teardown between device submission, copy completion and RX publication."""
import argparse
import ctypes as ct
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'2026-12-03-tx4-rro-close'))
import held
from held import hc, l, fw, g, returning as rx, linux, submit, outgoing, tx, need
from unicorn import UC_HOOK_CODE
from unicorn import riscv_const as rv

SHA=lambda v:hashlib.sha256(v).hexdigest()
RVPC=rv.UC_RISCV_REG_PC
MSTATUS=rv.UC_RISCV_REG_MSTATUS


class CopyReturn(held.JointReturn):
    stop_stage='inflight'

    def attach(self,addr,n,perm):
        if addr==rx.HOST_RING:
            need(n==512*24,'Unexpected RX ring geometry')
            self.cpu.mem_map_ptr(addr,n,perm,ct.addressof(self.machine.detach.backing[linux.RING]))
            return
        return super().attach(addr,n,perm)

    def begin_hot(self):
        super().begin_hot()
        m=self.machine;dma=m.rx_dma;alias=rx.uncached(dma)
        offset=m.rx_page-linux.PAGE;page=m.detach.backing[linux.PAGE]
        need(offset==dma-rx.bus(rx.HOSTBUF) and offset%4096==0 and 0<=offset<=ct.sizeof(page)-4096,
             'Bus/CPU address does not select the posted page')
        for addr in (dma,alias):
            self.cpu.mem_unmap(addr,4096);self.cpu.mem_map_ptr(addr,4096,3,ct.addressof(page)+offset)

    def during_copy(self,start,finish,fields,engine,observed,linux_poll,transfer,packet,posted,slot):
        u=self.cpu;m=self.machine;budget=30000
        def stage(start_pc,predicate):
            nonlocal budget
            count=0;stopped=False
            need(not predicate(),'Scheduled device transition was already visible')
            def edge(cpu,pc,width,unused):
                nonlocal count,stopped
                count+=1
                if predicate():stopped=True;cpu.emu_stop()
            hook=u.hook_add(UC_HOOK_CODE,edge)
            try:u.emu_start(start_pc,finish,count=budget)
            finally:u.hook_del(hook)
            budget-=count
            pc=u.reg_read(RVPC)
            need(budget>0 and stopped and pc!=finish and predicate() and count>1,'Missed scheduled device boundary')
            need(bytes(u.mem_read(pc,4))==self.code[pc-g.j.CODE:pc-g.j.CODE+4],'Suspension outside installed code')
            return pc
        def architecture():
            return tuple(u.reg_read(r) for r in (*g.j.R[1:32],RVPC,MSTATUS))
        def owners():
            return {key:bytes(u.mem_read(a,n)) for key,(a,n) in fields.items()}
        def linux_view():
            return bytes(m.vm.mem_read(m.desc,24)),bytes(m.vm.mem_read(m.rx_page,len(packet)+4))
        def inspect(label,*,payload,posted_to_linux,allow_poll):
            frame=observed();need(frame==linux_view(),'Firmware and Linux do not see the same bytes')
            wire,page=frame
            need(bool(int.from_bytes(wire[:4],'little')&1)==posted_to_linux and wire[12:16]==posted[12:16]
                 and page==(packet+b'\xa5'*4 if payload else b'\xa5'*(len(packet)+4)),'Visibility differs at '+label)
            result=m.empty_poll() if allow_poll else None
            need(m.owner(m.token)==submit.CACHE and not m.unmaps,'Premature TX release: '+label)
            return dict(stage=label,linux_poll=result,payload_visible=payload,descriptor_ready=posted_to_linux,
                        page=SHA(page),descriptor=SHA(wire))
        pc=stage(start,lambda:engine()['polls']==1)
        in_flight=engine();regs=architecture();initial=owners();busy_done=u.reg_read(g.j.R[10])
        need(in_flight['pending']==transfer and in_flight['control']==(len(packet)<<16|0x23)
             and not (in_flight['done'] or in_flight['copies'] or in_flight['returned']) and
             in_flight['cursor']==slot and not regs[-1]&8 and busy_done==0 and
             u.reg_read(g.j.R[16])==rx.GDMA+0x204 and u.reg_read(g.j.R[5])==8,'Not an outstanding masked channel-3 transfer')
        observations=[inspect('submitted',payload=False,posted_to_linux=False,allow_poll=True)]
        self.hot=False
        try:err=m.close()
        finally:self.hot=True
        need(regs==architecture() and engine()==in_flight and owners()==initial,'CLOSE changed a suspended worker or its DMA')
        observations.append(inspect('after-close',payload=False,posted_to_linux=False,allow_poll=not m.unregistered))
        pc2=stage(pc,lambda:len(engine()['copies'])==1)
        copied=engine();complete_done=u.reg_read(g.j.R[10])
        need(copied['polls']==2 and copied['pending'] is None and copied['done']==8 and not copied['returned']
             and copied['copies']==[transfer] and complete_done==8 and u.reg_read(g.j.R[16])==rx.GDMA+0x204,
             'Device copy was not completed exactly once')
        observations.append(inspect('copied-before-descriptor',payload=True,posted_to_linux=False,allow_poll=not m.unregistered))
        u.emu_start(pc2,finish,count=budget)
        final=engine()
        need(u.reg_read(RVPC)==finish and final['polls']==2 and final['copies']==[transfer] and
             final['control']==final['done']==0 and final['semaphore'] is None and final['returned']==1 and
             final['cursor']==(slot+1)%512,'Worker failed to publish and release its one device buffer')
        observations.append(inspect('published',payload=True,posted_to_linux=True,allow_poll=False))
        self.inflight_receipt=dict(suspended_pc=hex(pc),copied_pc=hex(pc2),opcode=self.code[pc-g.j.CODE:pc-g.j.CODE+4].hex(),
              status_reads=[busy_done,complete_done],transfer=list(transfer),
              bytes=len(packet),observations=observations,close_errno=err,firmware_buffer_returns=1,
              actual_worker_context_unchanged=True,modeled_completion=True)


class Detach(held.Detach):
    def external(self,name,args):
        if name!='disable_irq_nosync':return super().external(name,args)
        irq=args[0]
        need(irq in (70,71) and 'disable-irq-'+str(irq) not in self.events and
             self.host.lock==[l.MT+2200],'Wrong live CPU IRQ disable')
        self.events.append('disable-irq-'+str(irq))
        self.u.reg_write(l.A[0],0);self.u.reg_write(l.PC,self.u.reg_read(l.A[30]))
        return True


class Linux(linux.ReturnPath):
    def empty_poll(self):
        self.phase='waiting';before=(len(self.acks),len(self.refills),len(self.rx_consumed),len(self.removes))
        result=self.call(self.funcs[linux.POLL][0],linux.NAPI,1);self.polls+=1
        need(result==0 and before==(len(self.acks),len(self.refills),len(self.rx_consumed),len(self.removes)),
             'Linux consumed a descriptor before completion was published')
        return result

    def close(self):
        h=self.control
        if self.unregistered:
            h.lifecycle=self.detach
            h.call('mt7996_unregister_device',l.MT)
            need(l.rd(self.vm,l.MT+26824,8)==0 and l.rd(self.vm,linux.HOLD,1)==1,'Device not retained after unlink')
            err=hc.s32(l.rd(h.u,hc.ERR))
        else:
            h.lifecycle=None
            err=h.call('mt76_npu_rro_close',l.MT)
            need(l.rd(self.vm,l.MT+26824,8)==l.P,'Attached close unlinked the radio')
        need(err==(0 if h.case=='normal' else -5) and h.doorbell==1 and
             h.readbacks==int(h.case=='normal') and h.peer.calls==h.peer.retirements==1,'Unexpected close/ack')
        local=bytes(h.u.mem_read(hc.JOURNAL,30356));remote=h.peer.journal();a=g.words(local[:60]);b=g.words(remote[:60])
        need(a[2:9]==b[2:9]==(3,139,129,130,1,130,1) and not any(a[9:]+b[9:]) and
             local[60:]==remote[60:],'Close invented a join, DMA drain or extent release')
        return err

    def deliver(self,row,visited,unmaps,reports,consumed,cleanups):
        self.token=row['token'];self.unmaps=unmaps;self.polls=0
        v=self.vm;h=self.control;token=self.token
        self.detach=Detach(h);self.detach.arm(v)
        slot=l.rd(v,linux.RXQ+44,2);entry=linux.ENTRIES+40*slot;self.desc=linux.RING+24*slot
        self.rx_page=l.rd(v,entry,8);self.rx_dma=l.rd(v,entry+16,8);posted=bytes(v.mem_read(self.desc,24))
        need(slot==511 and self.owner(token)==submit.CACHE and l.rd(v,entry+32,2)==1800 and
             l.rd(v,self.desc+12)==self.rx_dma and self.rx_page==linux.PAGE+self.rx_dma-rx.bus(rx.HOSTBUF),
             'No matching Linux token and posted page')
        result,record=self.firmware.receive([8191,token,3,24575],mode='ready',host_slot=slot,posted=posted)
        need(result is not None and record['inflight_stop']==self.firmware.inflight_receipt,'No actual forwarded descriptor')
        payload,desc=result;self.event_length=len(payload)
        need(bytes(v.mem_read(self.desc,24))==desc and bytes(v.mem_read(self.rx_page,len(payload)))==payload and
             len(payload)==24 and len(self.refills)==511,'Event did not reach the actual preposted page/ring')
        if self.unregistered:
            need(self.polls==1 and self.owner(token)==submit.CACHE and not(unmaps or reports or consumed or self.removes or self.acks)
                 and l.rd(v,submit.CACHE+24,8)==submit.SKB and l.rd(v,submit.CACHE+34,2)==4096 and
                 l.rd(v,submit.CACHE+36)==submit.BUFFER and len(self.rx_consumed)==0,'Late DMA released detached resources')
        else:
            self.phase='ready';result=self.call(self.funcs[linux.POLL][0],linux.NAPI,1);self.polls+=1
            need(result==1 and self.owner(token)==0 and self.removes.count(token)==1 and
                 unmaps==[(submit.BUFFER,4096)] and reports==consumed==[submit.SKB] and
                 self.acks==[0] and len(self.refills)==512 and len(self.rx_consumed)==1,'Wrong attached completion')
            self.empty_poll()
            need(unmaps==[(submit.BUFFER,4096)] and self.removes.count(token)==1 and len(reports)==1,
                 'An empty subsequent poll released the mapping again')
        return dict(transport=h.case,entry='unregister' if self.unregistered else 'attached-close',token=token,
                    source_lock=LOCK,token_still_owned=bool(self.owner(token)),unmaps=[list(x) for x in unmaps],
                    polls=self.polls,reports=len(reports),rx_acks=self.acks,posted_pages=len(self.refills),
                    mmio_reads_after_doorbell=h.readbacks,doorbells=h.doorbell,provider_unlinked=not l.rd(v,l.MT+26824,8),
                    detach_events=self.detach.events,device=self.firmware.inflight_receipt,hardware=False,
                    manifest=MANIFEST,publication=LOADER,cold_broker_restored=True,real_linux_posted_pages=True)


LOCK='3231bac8221e5e4735395ba5c212cb4a948c041953d8883b35abf172862c489c'
BUILD=g.S/'dec03-tx4-rro-close/kbuild-a'
KRESULT='a254693449ce06f9203601fc3912c85894d604acadb14a901ed56135873ebf46'
WORK=g.S/'dec03-tx5-cold-inflight'
PAIR=WORK/'pair-a/logical/checked-pair'
MANIFEST='caad0d2da0fda7a85d1faa19c6f497fab2da8a6e29fe78f9afbc8bcb9a212f37'
PUB=WORK/'loader-c/tx5-loader'
LOADER='eee473ceff563e48f4f6ce37b578b6cfa544bfb857ab91f353f48c07c0fb3788'


def run(mode,case):
    src=json.loads(g.j.checked(g.ROOT/'firmware/source-lock.json',LOCK))
    provider=json.loads(g.j.checked(BUILD/'result.json',KRESULT))['builds']['corrected']['ko_sha256']
    plan,journal,broker,rows=fw.live();loader=json.loads(g.j.checked(PUB/'result.json',LOADER))
    need(loader['passed'] and MANIFEST in loader['inputs'].values(),'Incorrect project loader receipt')
    pins=tuple(src['checked_npu_pair'][n] for n in ('code','data'))
    with tempfile.TemporaryDirectory() as temp:
        elfs,hooks=l.make(Path(temp),BUILD/'corrected/airoha_npu.ko',provider);h=hc.Host(elfs,hooks,plan)
        h.initialize(rows,g.source_trace());h.case=case
        h.peer=fw.Firmware(plan,broker,publication=(PAIR,PUB/'nominal',MANIFEST,loader['publication_output']))
        images,geom,kernel,_,_=tx.drivers();guest=CopyReturn(h.peer,PAIR,pins=pins,manifest_pin=MANIFEST,retry=True)
        m=Linux(kernel,geom,guest,busy=False);m.control=h;m.unregistered=mode=='unregister';guest.machine=m
        txp=outgoing.Peer(PAIR,pins=pins,manifest_pin=MANIFEST)
        _,row=submit.enqueue(images,npu=True,group=1,length=4096,mac=False,coherent=False,token=8194,
                       fixed=True,dma_addr=submit.BUFFER,mapping_owner=True,complete=txp.run,return_path=m)
        return row['returned']


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('entry',choices=['attached','unregister'])
    p.add_argument('transport',choices=['normal','reply-lost']);a=p.parse_args()
    print(json.dumps(run(a.entry,a.transport),indent=2))
