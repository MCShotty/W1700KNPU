"""Execute the actual PPE table-2 handler and both of its config helpers in a register-storage model, not on a device."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
from unicorn import Uc,UC_ARCH_RISCV,UC_MODE_RISCV32,UC_PROT_EXEC,UC_PROT_READ,UC_PROT_WRITE,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from unicorn import riscv_const as rv
from startup_pair import HERE,ROOT,BASE,CACHE,cold,views,need,sha,digest,get

RANGES={0x84005eae:0x84005ebe,0x84008c94:0x84008f6e,0x84007c08:0x84007e6c,0x840075d6:0x8400762c}
SOC=0x1fb00000;PPE=0x1fb50000;SRAM=0x3e900000;STACK=0x454c0000;END=0x454e0000
REG=[getattr(rv,'UC_RISCV_REG_X'+str(i)) for i in range(32)]
PINS=('e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643','61a75afb052feed2ceb2f3023e16f50317c05c78f9c8e564bf01924ce39c7ec1')


def trial(code,data,chip,seed):
    u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32);ro=UC_PROT_READ|UC_PROT_EXEC;rw=UC_PROT_READ|UC_PROT_WRITE
    u.mem_map(BASE,(len(code)+4095)&~4095,ro);u.mem_write(BASE,code)
    for addr,n in ((SRAM+0x4000,0x1000),(SOC,4096),(PPE,0x3000),(STACK,4096)):u.mem_map(addr,n,rw)
    u.mem_map(END,4096,ro);u.mem_write(SRAM+0x4000,data[0x4000:0x5000].ljust(4096,b'\0'))
    pattern=bytes((i*37+seed)&255 for i in range(256));u.mem_write(PPE,pattern*48)
    u.mem_write(SOC+0x64,struct.pack('<I',chip<<16));pcs=[];records=[]
    entry=struct.unpack_from('<I',data,0x134)[0];need(entry==0x84005eae,'Wrong PPE table handler')
    def step(_,pc,n,ctx):
        need(any(lo<=pc<hi for lo,hi in RANGES.items()),'Unexpected executed PPE path: '+hex(pc));pcs.append(pc)
    def effect(vm,op,addr,n,val,ctx):
        if STACK<=addr<STACK+4096:return
        k='read' if op==UC_MEM_READ else 'write';pc=vm.reg_read(rv.UC_RISCV_REG_PC)
        need(n==4 and not addr&3 and (addr==SOC+0x64 or PPE<=addr<PPE+0x3000 or SRAM+0x4000<=addr<SRAM+0x5000),
             'Unscoped PPE effect at '+hex(addr))
        if op==UC_MEM_READ:val=int.from_bytes(vm.mem_read(addr,n),'little')
        records.append((k,pc,addr,n,val&0xffffffff))
    u.hook_add(UC_HOOK_CODE,step);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,effect)
    for i in range(1,32):u.reg_write(REG[i],0x71000010+i*11)
    u.reg_write(REG[1],END);u.reg_write(REG[2],STACK+0xfc0);saved=[u.reg_read(REG[i]) for i in (2,3,4,8,9,*range(18,28))]
    u.emu_start(entry,END,count=2500)
    need(u.reg_read(rv.UC_RISCV_REG_PC)==END and u.reg_read(REG[10])==1 and saved==[u.reg_read(REG[i]) for i in (2,3,4,8,9,*range(18,28))],
         'PPE deinit did not return normally')
    need(all(pcs.count(k)==1 for k in RANGES) and len(pcs)==len(set(pcs)),'Unexpected repeated instruction or helper')
    return dict(returned=1,instructions=len(pcs),executed_entries=[p for p in pcs if p in RANGES],device_events=records,
                event_sha256=digest(json.dumps(records,separators=(',',':')).encode()))


def run():
    raw=cold.parent.cold.ORIG;retail=tuple((raw/n).read_bytes() for n in ('en7581_MT7996_npu_rv32.bin','en7581_MT7996_npu_data.bin'))
    need(tuple(map(digest,retail))==PINS,'Different stock pair')
    checked=views(CACHE);cohorts={'retail':retail,'tx7':checked['selected'],'integrated':checked['startup']}
    rows={};summary={}
    for chip in (0,0xa,0xb,0xc,0xe,0xf,0x10):
        for seed in (0x35,0xca):
            key=f'{chip:#x}:{seed:#x}';runs={k:trial(*v,chip,seed) for k,v in cohorts.items()}
            need(runs['retail']==runs['tx7']==runs['integrated'],'Different actual PPE handler behavior')
            r=runs['tx7'];events=r.pop('device_events')
            reads=Counter(a for k,p,a,n,v in events if k=='read');writes=Counter(a for k,p,a,n,v in events if k=='write')
            rows[key]=dict(**r,chip_word=chip<<16,initial_pattern=seed,reads={hex(a):n for a,n in sorted(reads.items())},
                           writes={hex(a):n for a,n in sorted(writes.items())})
            summary[hex(chip)]=sorted(hex(a) for a in writes if PPE<=a<PPE+0x3000)
    baseline=ROOT/'research/checkpoints/2026-11-18-npu-ppe-stop/EVIDENCE.json'
    return dict(selected_lock=get(HERE/'PAIR.json')['build']['production_lock'],cohorts={k:dict(code=digest(c),data=digest(d)) for k,(c,d) in cohorts.items()},
                intervals={hex(a):dict(end=b,sha256=digest(retail[0][a-BASE:b-BASE])) for a,b in RANGES.items()},cases=rows,
                config_write_addresses=summary,stock_cfg_receipt=sha(baseline),
                physical=False,epoch_read=False,drain_credit=False,
                scope='Standalone genuine code selected from initialized table, not a new mailbox/host deinit transaction. Normal chip discriminants and register seeds are modeled, not current board identity or physical state.')


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');a=ap.parse_args();r=run();s=json.dumps(r,sort_keys=True,indent=2)+'\n'
    dst=HERE/'PPE_NATIVE.json'
    if a.write:dst.write_text(s)
    else:need(dst.read_bytes()==s.encode(),'Different PPE comparison')
    print(len(r['cases']),'config cases on three native cohorts; no physical retirement claim')
