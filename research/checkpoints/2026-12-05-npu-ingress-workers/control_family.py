"""Distinguish the executed selected V2 STOP from the independent legacy stop and buffer-reset paths."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import sys
from unicorn import Uc,UC_ARCH_RISCV,UC_MODE_RISCV32,UC_PROT_READ,UC_PROT_WRITE,UC_PROT_EXEC,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from unicorn import riscv_const as rv
HERE=Path(__file__).resolve().parent;NEW=HERE.with_name('2026-12-05-npu-rx-startup-integration');sys.path.insert(0,str(NEW))
from startup_pair import views,ROOT,BASE,get,sha,digest,need,cold
sys.path.insert(0,str(HERE/'workers/12-poll-execution'))
import poll_execution as wait

SET=0x8400e084;DIAG=0x840048f4;WAIT=0x8400990e;SECOND=0x84009960;IDA=0x8400a3bc
RAM=0x3e900000;STACK=0x443a0000;END=0x443c0000
REG=[getattr(rv,'UC_RISCV_REG_X'+str(i)) for i in range(32)]
def observe(code,data,selector):
    need(selector in (4,6),'Unexpected legacy operation')
    vm=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32);vm.mem_map(BASE,(len(code)+4095)&~4095,UC_PROT_READ|UC_PROT_EXEC);vm.mem_write(BASE,code)
    vm.mem_map(RAM,0x8000,UC_PROT_READ|UC_PROT_WRITE);vm.mem_write(RAM,data[:0x8000])
    vm.mem_map(STACK,4096,UC_PROT_READ|UC_PROT_WRITE);vm.mem_map(END,4096,UC_PROT_READ|UC_PROT_EXEC)
    vm.reg_write(REG[1],END);vm.reg_write(REG[2],STACK+0xf80);vm.reg_write(REG[3],RAM+0x13a8)
    vm.reg_write(REG[10],selector);vm.reg_write(REG[11],0);vm.reg_write(REG[12],0)
    events=[];pcs=[];stores=[];labels={DIAG:'diagnostic',WAIT:'index_wait',SECOND:'pending_count_wait',IDA:'id_init'}
    def pc(u,p,n,_):
        pcs.append(p)
        if p in labels:
            events.append(dict(role=labels[p],pc=p,ra=u.reg_read(REG[1]),a0=u.reg_read(REG[10])))
            if p==DIAG:
                u.reg_write(REG[10],0);u.reg_write(rv.UC_RISCV_REG_PC,u.reg_read(REG[1]))
            else:
                need(selector==6 and p==WAIT,'Unexpected normal stop helper');u.emu_stop()
    def mem(u,op,addr,n,value,_):
        if op==UC_MEM_READ or STACK<=addr<STACK+4096:return
        need(RAM+0x46e0<=addr<addr+n<=RAM+0x4700,'Unexpected legacy status write')
        stores.append(dict(pc=u.reg_read(rv.UC_RISCV_REG_PC),word=addr-RAM,width=n,value=value&((1<<(8*n))-1)))
    vm.hook_add(UC_HOOK_CODE,pc);vm.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,mem)
    vm.emu_start(SET,END,count=400)
    at=vm.reg_read(rv.UC_RISCV_REG_PC)
    if selector==4:
        need(at==END and [p['role'] for p in events]==['diagnostic'] and
             sorted((s['word'],s['width'],s['value']) for s in stores)==sorted([(0x46f5,1,1),(0x46ec,4,0),(0x46f0,4,0),
                  (0x46f9,1,0),(0x46f8,1,0),(0x46fa,1,0)]),'Unrecognized retail STOP stores')
    else:need(at==WAIT and [p['role'] for p in events]==['diagnostic','index_wait'] and not stores,'Wrong first buffer-reset boundary')
    return dict(selector=selector,stop=at,returned=(at==END),events=events,status_stores=stores,pcs_sha256=digest(struct.pack('<'+'I'*len(pcs),*pcs)),
                steps=len(pcs),diagnostic_return_modeled=True,queued_buffer_reset_executed=False)


def run():
    cs=views();status=get(NEW/'STOP_OWNER.json');native={};previous=None;poll={}
    orig=cold.parent.cold.ORIG
    retail=[(orig/f).read_bytes() for f in ('en7581_MT7996_npu_rv32.bin','en7581_MT7996_npu_data.bin')]
    need([digest(b) for b in retail]==['e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643','61a75afb052feed2ceb2f3023e16f50317c05c78f9c8e564bf01924ce39c7ec1'],'Old firmware pin differs')
    for k,pair in [('retail',retail),('selected',cs['selected']),('startup',cs['startup'])]:
        rows={str(s):observe(*pair,s) for s in (4,6)}
        need(previous is None or previous==rows,'Normal legacy dispatch differs across cohorts')
        previous=rows;native[k]=dict(code=digest(pair[0]),results=rows)
        if k=='retail':continue
        result=wait.check(pair[0]);summary={}
        for name,row in result['cases'].items():
            summary[name]={x:row.get(x) for x in ('outcome','stop_pc','pending')}
            summary[name]['events']=len(row['trace']);summary[name]['trace_sha256']=digest(json.dumps(row['trace'],separators=(',',':')).encode())
        for i in (WAIT-BASE,SECOND-BASE,0x100):
            bad=bytearray(pair[0]);bad[i]^=1
            try:wait.check(bad)
            except wait.InputError:pass
            else:raise ValueError('Unpinned mutation reached the wait oracle')
        poll[k]=dict(code=result['code_sha256'],label=result['cohort'],cases=summary)
    need(poll['selected']['cases']==poll['startup']['cases'] and not status['traces']['9']['hits']['retail_wifi_set'] and
         sum(int(z['op']=='write') for z in status['traces']['9']['mutation_path'])==1,'STOP/legacy scopes changed')
    return dict(native=native,wait_suites=poll,checked_stop=sha(NEW/'STOP_OWNER.json'),physical=False,drain_credited=False,
                limit='Actual selected STOP is a separate early-owner observation. Legacy SET4 executes only on isolated CPU state. SET6 stops before the first wait. The waits are separately executed with bounded input traces, not on a live owner or hardware.')


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args();r=run();s=json.dumps(r,sort_keys=True,indent=2)+'\n'
    out=HERE/'CONTROL_FAMILY.json'
    if a.write:out.write_text(s)
    else:need(out.read_bytes()==s.encode(),'Different control family evidence')
    print('Checked STOP, legacy SET4, SET6 frontier and fourteen isolated wait schedules distinguished')
