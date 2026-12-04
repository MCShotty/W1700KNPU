"""Observe the real first ten selected exchanges and the STOP dispatch, without changing a guest field."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
from unittest.mock import patch

from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from unicorn import riscv_const as rv

HERE=Path(__file__).resolve().parent
COLD=HERE.with_name('2026-12-04-npu-cold-admission');sys.path.insert(0,str(COLD))
import capture_gate as prior
from capture_gate import owner,stage,get,need,sha
from reclaim_reads import timeline
BASE=0x84000000;ADMISSION=0x3e906100;BARRIER=0x3e906000
NAMES=('npu_control_v2_dispatch_gate','npu_admission_control','npu_admission_close','npu_barrier_stop',
       'npu_barrier_record_drain','npu_barrier_prepare','npu_barrier_release','npu_barrier_arm','npu_admission_retire_irq')
INLINE=0x8404098a;CALL=0x84040996;RETURN=0x8404099a
LEGACY={'retail_wifi_set':0x8400e084,'retail_wifi_get':0x8400d7ca,'ppe_deinit':0x84005eae}
IRQ=('npu_emulation_irq_dispatch','npu_emulation_mailbox');MBOX=0x1ec0c000
X=[getattr(rv,'UC_RISCV_REG_X'+str(i)) for i in range(32)]
class EndOfPrefix(Exception):pass


def symbols():
    raw=owner.I['RAW'];m=get(raw/'manifest.json');item=m['components']['base'];path=raw/Path(item['path']).relative_to(owner.I['LOGICAL'])
    need(sha(path)==item['sha256'],'Wrong selected base ELF')
    code=(raw/'CODE.bin').read_bytes();regions={}
    with path.open('rb') as fd:
        e=ELFFile(fd);t=e.get_section_by_name('.symtab')
        for name in (*NAMES,*IRQ):
            row,=t.get_symbol_by_name(name);a=row['st_value'];n=row['st_size'];sec=e.get_section(row['st_shndx']);i=a-sec['sh_addr']
            need(sec['sh_flags']&4 and n and code[a-BASE:a+n-BASE]==sec.data()[i:i+n],'Different selected CPU code for '+name)
            regions[name]=(a,a+n)
    need(regions['npu_admission_control'][0]<INLINE<CALL<RETURN<regions['npu_admission_control'][1] and
         int.from_bytes(code[INLINE-BASE:INLINE-BASE+2],'little')==0xc114 and
         code[CALL-4-BASE:CALL+4-BASE]==bytes.fromhex('97f0ffffe780c06d'),'Unrecognized inlined close or STOP call')
    return regions,code,item['sha256']


def trace(u,regions,code,invoke,fields,request,alias,hart):
    events=[];access=[];classes=Counter();io=[];gates=Counter();handles=[]
    packet={};irq={};pending={};bus_inputs=[];packet_words=[]
    plan,capacity=struct.unpack('<II',u.mem_read(fields['bootstrap']+32+40,8))
    need((plan,capacity)==(request,256) and alias==((request&0x3fffffff)|0x40000000),'Different checked mailbox translation')
    entries={a:n for n,(a,b) in regions.items()};special={**entries,**{p:k for k,p in LEGACY.items()},INLINE:'inline_close_store',CALL:'call_stop',RETURN:'returned_stop'}
    def reg(n):return u.reg_read(X[n])
    def pc(vm,at,n,_):
        if at in pending:
            index,evt=pending.pop(at);evt['value']=reg(index);bus_inputs.append(evt)
        k=special.get(at)
        if k is not None:
            need(bytes(vm.mem_read(at,n))==code[at-BASE:at-BASE+n],'Wrong code at observed PC')
            gates[k]+=1
            row=dict(event=k,pc=at)
            if k=='npu_emulation_mailbox':
                need(not irq and hart()==0 and reg(10)==8,'Not the normal hart-0 mailbox IRQ')
                irq.update(source=reg(10),hart=hart())
            if k=='npu_control_v2_dispatch_gate':
                need(reg(13)==alias and reg(14)==80 and not packet,'Unbound checked control argument')
                packet.update(host=request,alias=reg(13),bytes=reg(14));row.update(packet=dict(packet),a3=reg(13),a4=reg(14))
            if k in ('inline_close_store','call_stop','returned_stop','npu_barrier_stop'):row['a0']=reg(10)
            if k=='inline_close_store':row['stored']=reg(13)
            if k=='npu_barrier_stop':row['ra']=reg(1)
            events.append(row)
    def mem(vm,op,a,n,value,_):
        at=vm.reg_read(rv.UC_RISCV_REG_PC)
        owner_name=next((k for k,(lo,hi) in regions.items() if lo<=at<hi),None)
        if owner_name is None:return
        direction='read' if op==UC_MEM_READ else 'write'
        if owner_name in IRQ:
            if owner_name=='npu_emulation_mailbox' and direction=='read' and a in (MBOX+0x30,MBOX+0x34,MBOX+0x3c):
                ins=int.from_bytes(code[at-BASE:at-BASE+4],'little');half=ins&0xffff
                if ins&0x707f==0x2003:width,rd=4,ins>>7&31
                elif half&0xe003==0x4000:width,rd=2,8+(half>>2&7)
                else:raise ValueError('Unexpected mailbox input load at '+hex(at))
                need(n==4 and rd and not pending,'Ambiguous unretired mailbox input')
                pending[at+width]=(rd,dict(op=direction,address=a,width=n,pc=at,retired_at=at+width,rd=rd))
            return
        if BARRIER<=a<BARRIER+104:group='barrier'
        elif ADMISSION<=a<ADMISSION+44:group='admission'
        elif fields['session']<=a<fields['session']+20:group='control_session'
        elif 0x3e800000<=a<0x3ea00000:group='sram'
        elif BASE<=a<BASE+len(code):group='code_or_local_stack'
        elif packet and packet['alias']<=a<a+n<=packet['alias']+packet['bytes']:group='bound_control_packet'
        else:group='other_bus'
        classes[(owner_name,group,direction)]+=1
        if group=='bound_control_packet':packet_words.append(dict(pc=at,address=a,width=n,op=direction))
        if group=='other_bus':io.append(dict(pc=at,address=a,width=n,op=direction))
        if owner_name=='npu_barrier_stop' or at==INLINE or group in ('barrier','admission') and direction=='write':
            row=dict(function=owner_name,pc=at,address=a,width=n,op=direction)
            if group=='barrier' or a in (ADMISSION,ADMISSION+4,ADMISSION+8):
                row['value']=int.from_bytes(vm.mem_read(a,n),'little') if direction=='read' else value&((1<<(8*n))-1)
            access.append(row)
    try:
        handles.append(u.hook_add(UC_HOOK_CODE,pc,begin=min(a for a,b in regions.values()),end=max(b for a,b in regions.values())-1))
        for a in LEGACY.values():handles.append(u.hook_add(UC_HOOK_CODE,pc,begin=a,end=a))
        handles.append(u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,mem))
        result=invoke()
    finally:
        for k in reversed(handles):u.hook_del(k)
    need(not pending and irq and sorted((e['address'],e['value']) for e in bus_inputs)==
         [(MBOX+0x30,request),(MBOX+0x34,80),(MBOX+0x3c,1)],'Incomplete retired mailbox inputs')
    return result,dict(entries=events,packet=packet,packet_words=packet_words,plan=dict(request_base=plan,request_bytes=capacity),
                       irq=dict(irq,input_reads=bus_inputs),hits={n:gates[n] for n in (*NAMES,*LEGACY,'inline_close_store','call_stop','returned_stop')},
                       mutation_path=access,access_classes=[dict(function=f,region=g,op=s,count=v) for (f,g,s),v in sorted(classes.items())],
                       other_bus_accesses=io)


def inner():
    selected=get(COLD/'GATE_OWNER.json');history=timeline(selected);expected=get(owner.BASE/'proof/trial-01/wire.json')
    fields,_=prior.symbols();regions,code,elf=symbols();need(sha256(code).hexdigest()==selected['code'],'Image identity')
    rows=[];traces={};ref=[];peer=owner.c._dma.Peer;real=peer.wire;end=EndOfPrefix('before wire 11')
    def watch(self,serial,req):
        vm=self.h.cpu
        if not ref:ref.append(vm)
        need(vm is ref[0] and serial==len(rows)+1,'Different CPU owner')
        if serial==11:raise end
        before,_=prior.sample(vm,fields);need(before==history[serial]['before'],'Different pre-wire state '+str(serial))
        if serial in (8,9,10):
            result,obs=trace(vm,regions,code,lambda:real(self,serial,req),fields,self.h.request_address,self.h.request_alias,lambda:self.h.hart)
            traces[str(serial)]=obs
        else:result=real(self,serial,req)
        flag,reply=result;after,_=prior.sample(vm,fields)
        need([serial,req.hex(),flag,reply.hex()]==expected[serial-1] and after==history[serial]['after'],'Different wire or post-state '+str(serial))
        row=dict(serial=serial,request_sha256=sha256(req).hexdigest(),reply_sha256=sha256(reply).hexdigest(),reply_flags=flag)
        if serial in (1,8,9,10):
            q=struct.unpack('<20I',req);a=struct.unpack('<20I',reply)
            need(q[2]==0x3243514e and a[2]==0x3252514e,'Wrong control envelope')
            row.update(operation=q[5],epoch=a[6],status=a[9],caps=a[10],parked=a[11],ready=a[12],drain=a[13],released=a[14],armed=a[15],sequence=a[16])
        rows.append(row);return result
    try:
        with patch.object(peer,'wire',watch):owner.inner()
    except (EndOfPrefix,RuntimeError) as exc:
        cause=exc
        while cause is not None and cause is not end:cause=cause.__cause__
        if cause is not end:raise
    else:raise ValueError('Missing before-wire-11 stop boundary')
    need(len(rows)==10,'Missing native replies')
    print('POINT '+json.dumps(dict(prefix_stop_trace=traces),sort_keys=True),flush=True)
    s=traces['9'];h=s['hits'];r=regions['npu_barrier_stop']
    need(h['inline_close_store']==h['call_stop']==h['npu_barrier_stop']==h['returned_stop']==1 and
         all(h[n]==0 for n in ('npu_admission_close',*NAMES[4:],*LEGACY)),'Unexpected STOP route')
    need(not s['other_bus_accesses'] and [(e['address'],e['op'],e.get('value')) for e in s['mutation_path']]==
         [(ADMISSION,'write',1),(BARRIER,'read',1),(BARRIER+16,'read',0),(BARRIER+4,'read',0)],'Changed STOP witnesses')
    need(next(e for e in s['entries'] if e['event']=='returned_stop')['a0']==1,'Unexpected STOP epoch')
    return dict(schema='selected-tx7-early-stop/v1',source_lock=selected['source_lock'],code=selected['code'],
                selected_base_elf=elf,full_owner=sha(COLD/'GATE_OWNER.json'),wire=selected['wire'],matched=10,
                stopped_before=11,rows=rows,traces=traces,observed_state_before_stop=history[9]['before']['barrier'],
                observed_state_after_stop=history[9]['after']['barrier'],hardware=False,observer_guest_writes=False,
                limit='Normal selected cold owner, already stopped at epoch 1. Traces cover named native control functions; not physical bus-wide exclusion or a running-owner retirement test.')


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--inner',action='store_true');p.add_argument('--write',action='store_true');a=p.parse_args()
    if a.inner:print('RESULT '+json.dumps(inner(),sort_keys=True),flush=True)
    else:
        with patch.object(stage,'__file__',__file__):result=stage.run()
        s=json.dumps(result,sort_keys=True,indent=2)+'\n';out=HERE/'STOP_OWNER.json'
        if a.write:out.write_text(s)
        else:need(out.read_bytes()==s.encode(),'Different STOP owner proof')
        print('Verified actual native STOP and adjacent bind/status on the same reset-born owner')
