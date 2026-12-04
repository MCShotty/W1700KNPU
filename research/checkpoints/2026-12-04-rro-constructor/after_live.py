"""Withhold the actual MCU call; run native CLOSE concurrently on another stack."""
import json
import struct
from hashlib import sha256

from staging import MT,P,LIFE,rd,put,need,l,g,hc
from bus import HW


def exercise(h,w,wire,out):
    u=h.u; obs=h.obs; mem=obs.cpu; pci=u.context_save();pci_pc=u.reg_read(l.PC);pci_sp=u.reg_read(l.SP)
    original=bytes(u.mem_read(pci_sp,hc.SPTOP-pci_sp))
    owner,hbindings=h.reset_alloc;sid,wlan,tid,serial=9,42,5,17
    record=owner+136+sid*56;ba=hbindings+sid*24;queued=[];cmds=[]
    worker=u.context_save();worker_sp=h.alloc(65536)+0xf000;closer_sp=h.alloc(65536)+0xf000
    workfn=h.sym['mt7996_wed_rro_work'][0];mcu=h.sym['mt7996_mcu_wed_rro_reset_sessions'][0]
    va,dma,n=w.rro[2+sid//8];alias=g.alias(dma);delta=(sid%8)*8192;table=0x3e901fdc+4*(sid//8)
    start=bytes(mem.mem_read(alias,n))
    need(len(obs.history)==270 and wire.pos==301 and obs.mem.get32(table)==alias and n==65536 and
         rd(u,record+44,2)==sid and rd(u,record+24)==1 and not rd(u,record+49,1),'Wrong LIVE owner')

    def journal():
        a=rd(u,LIFE+2312,8);local=bytes(u.mem_read(a+216,30356))
        need(local==bytes(mem.mem_read(obs.broker+232,30356)),'Reset or CLOSE journal mismatch')
        f=list(struct.unpack_from('<15I',local));slot=list(struct.unpack_from('<6I',local,30356-(1025-sid)*24))
        return dict(sha256=sha256(local).hexdigest(),header=f,record=slot)

    def rpc(value):
        op=(5,6,8)[len(cmds)];raw=bytes(u.mem_read(hc.BUF,256));a=g.words(raw)
        need(a[:8]==(63,2,0x3151524e,1,256,296+len(cmds),op,0) and
             value==wire.pos+1==h.regs[hc.SERIAL]+1 and h.order==[hc.ADDR,hc.LENGTH,hc.FLAGS] and
             h.lock==[MT+2200,P+1264,hc.CTRL] and h.regs[hc.ADDR]==hc.DMA and h.regs[hc.FLAGS]==1,
             'Unowned late RRO operation: '+str((op,value,a[:8],h.lock)))
        body={5:(sid,1,130,3,sid,0,0,0),6:(sid,1,130),8:(1,131)}[op]
        need(a[18:18+len(body)]==body and not any(a[18+len(body):]),'Wrong reset/close body: '+str(a[18:27]))
        obs.base,obs.size,obs.table,obs.reset_delta_plus_one=((alias+delta,8192,table,delta+1)
                                                              if op==5 else (0,0,0,0))
        h.order.clear();flags,reply=wire.wire(value,raw)
        need(flags==7 and reply==raw[:8]+b'NRR1'+raw[12:],'Unacknowledged late RRO operation')
        h.regs[hc.FLAGS]=flags;u.mem_write(hc.BUF,reply);h.regs[hc.SERIAL]=value
        cmds.append([value,op,a[5],*body]);return 0

    base_external=w.external
    def service(name,args):
        if name!='ieee80211_queue_work':return base_external(name,args)
        hw,work=args[:2]
        need(hw==HW and MT<=work<MT+0x10000 and rd(u,work+24,8)==workfn and not queued and
             rd(u,owner+72) and not rd(u,owner+108,1),'Unexpected work scheduling')
        queued.append(work);u.reg_write(l.PC,u.reg_read(l.A[30]));return True

    def call(name,args,sp,stop=None):
        old=u.context_save()
        try:
            for reg,value in zip(l.A,args):u.reg_write(reg,value)
            u.reg_write(l.SP,sp);u.reg_write(l.A[30],l.END)
            end=stop if stop is not None else l.END
            u.emu_start(h.sym[name][0],end,timeout=30000000,count=20000000)
            need(u.reg_read(l.PC)==end and (stop is not None or u.reg_read(l.SP)==sp) and not h.lock,
                 'Incomplete late call: '+name)
            return u.context_save() if stop is not None else hc.s32(u.reg_read(l.A[0]))
        except BaseException:
            print('Late boundary',name,h.where(u.reg_read(l.PC)),h.where(u.reg_read(l.A[30])-4),wire.pos,flush=True);raise
        finally:u.context_restore(old)

    h.stage_name='after-live';h.late_rpc=rpc;w.external=service
    try:
        need(call('mt7996_npu_rro_ba_bind',(MT,sid,wlan,wlan,tid,serial),h.caller)==0 and rd(u,ba,8)==serial and
             call('mt7996_npu_rro_reset_enqueue',(MT,sid,wlan,tid),h.caller)==0 and len(queued)==1 and
             rd(u,ba+8,8)==serial and rd(u,record+49,1)==1 and rd(u,owner+40,8)==record,'BA work did not queue')
        worker=call('mt7996_wed_rro_work',(queued[0],),worker_sp,mcu);u.context_restore(worker)
        sp=u.reg_read(l.SP);frame=bytes(u.mem_read(sp,worker_sp-sp))
        pre=journal()
        need((u.reg_read(l.A[0]),u.reg_read(l.A[1]))==(MT,sid) and wire.pos==303 and rd(u,owner+109,1) and
             rd(u,record+49,1)==5 and rd(u,record+28)==130 and pre['record']==[1,1,130,4,0,0] and
             obs.history[-2][0]==2050 and obs.history[-1][0]==0 and bytes(mem.mem_read(alias,n))==start==
             bytes(u.mem_read(va,n)) and obs.mem.get32(table)==alias,'Reset did not stop at true MCU entry')
        (out/'worker-at-mcu.json').write_text(json.dumps(pre)+'\n')
        call('mt7996_npu_rro_reset_close',(MT,),closer_sp)
        need(rd(u,owner+108,1)==rd(u,owner+109,1)==rd(u,owner+111,1)==1 and not rd(u,owner+110,1)
             and rd(u,owner+24,8)!=owner+24,'Radio CLOSE did not retain its in-flight reset owner')
        need(call('mt76_npu_rro_close',(MT,),closer_sp)==0 and wire.pos==304 and len(cmds)==3 and
             hc.s32(rd(u,P+1468))==-108,'Provider CLOSE did not latch shutdown')
        post=journal()
        need(post['header']==[0x314f5252,0,3,139,129,131,1,131,1,0,0,0,0,0,0] and post['record']==pre['record']
             and rd(u,record+49,1)==5 and u.reg_read(l.PC)==mcu and u.reg_read(l.SP)==sp
             and bytes(u.mem_read(sp,len(frame)))==frame and not h.cmds and not h.packets and
             not any(g.j.words(mem,g.j.STATE+52,13)),'CLOSE advanced a worker, acknowledgement or drain')
        need(call('mt76_npu_rro_close',(MT,),closer_sp)==0 and wire.pos==304 and journal()==post,
             'Duplicate CLOSE sent a second RPC or changed the journal')
        result=dict(mode='fresh-constructor-continuation',synthetic_ba=dict(id=sid,wlan=wlan,tid=tid,serial=serial),
                    actual_worker=True,wire=cmds,reset_effects=obs.history[-3][0],pre_close=pre,post_close=post,
                    provider_error=-108,duplicate_close_messages=0,cpu_join=False,physical_drains=0,
                    mcu_entry_not_executed=True,radio_reply=False,physical_router=False)
    finally:
        u.context_restore(pci);h.stage_name=None;w.external=base_external
    need(u.reg_read(l.PC)==pci_pc and u.reg_read(l.SP)==pci_sp and bytes(u.mem_read(pci_sp,len(original)))==original,
         'Original PCI frame changed after in-flight CLOSE')
    (out/'close.json').write_text(json.dumps(result,indent=2)+'\n')
    print('Native RRO close while worker is at MCU entry:',post['sha256'],flush=True)
