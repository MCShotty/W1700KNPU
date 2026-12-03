"""Run the published hart-3 host worker and hart-2 WFDMA worker. Only the GDMA hardware is modeled."""
import hashlib
import json
from pathlib import Path
import sys

from unicorn import (Uc,UcError,UC_ARCH_RISCV,UC_MODE_RISCV32,UC_HOOK_CODE,
                     UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ)
from unicorn import riscv_const as rv

import host
from wire import CHECKED,CODE,DATA,MMIO,RINGS,STOP,SIZE,R,put,rd,require,checked,RW,RX

GDMA=0x1fb30000
STAGES=(0x44000000,0x44100000)
META=(0x44400000,0x44500000)
WFD=(0x45000000,0x45100000)
WIRE=(0x46000000,0x46200000)
REGS=(0x48000000,0x48001000)
HOST_DEPTH=(1024,512)
WIRE_DEPTH=(512,1024)
MANIFEST='9477d41f2d6af41e2968886a17dd7adb9cb035e66c21bbfb3ceb8373cdd43ad6'

def uncached(addr): return (addr&0x3fffffff)|0x40000000
def bus(addr): return (addr&0x3fffffff)|0x80000000


class Peer:
    def __init__(self,pair,*,pins=CHECKED,manifest_pin=MANIFEST):
        manifest=json.loads(checked(pair/'manifest.json',manifest_pin))
        self.code,self.data=[checked(pair/n,p) for n,p in zip(('CODE.bin','DATA.bin'),pins)]
        h,=[h for h in manifest['hooks'] if h['site']==CODE+0x53a6]
        require(h['symbol']=='npu_emulation_gdma_copy' and
                self.code[0x53a6:0x53aa].hex()==h['after'],'Wrong installed GDMA hook')
        self.guard=h['target']

    def run(self,desc,row,*,busy=False):
        lane=row['group']; n=HOST_DEPTH[lane]; k=WIRE_DEPTH[lane]
        u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32)
        for address,sz,prot in [(CODE,(len(self.code)+4095)&~4095,RX),(DATA,65536,RW),
                                (MMIO,4096,RW),(GDMA,4096,RW),(STOP,4096,RX),(0x42000000,16384,RW)]:
            u.mem_map(address,sz,prot)
        u.mem_write(CODE,self.code); u.mem_write(DATA,self.data)
        for g in range(2):
            for a,sz in [(RINGS[g],HOST_DEPTH[g]*SIZE),(STAGES[g],512*16),(META[g],4096),
                         (WFD[g],WIRE_DEPTH[g]*16),(WIRE[g],WIRE_DEPTH[g]*256),(REGS[g],4096)]:
                u.mem_map(a,sz,RW)
            put(u,MMIO+0xa0+g*16,RINGS[g]&0x3fffffff)
            put(u,MMIO+0xa4+g*16,HOST_DEPTH[g])
            put(u,MMIO+0x180+g*16,0x01400000+g*0x100000)
        u.reg_write(R[1],STOP)
        u.emu_start(CODE+0xf832,STOP,count=100)
        require(u.reg_read(rv.UC_RISCV_REG_PC)==STOP and
                [rd(u,DATA+i) for i in (0x4728,0x4724)]==list(HOST_DEPTH),'Wrong host bootstrap')
        hd=RINGS[lane]+(n-1)*SIZE
        stage=STAGES[lane]+511*16
        wd=WFD[lane]+(k-1)*16
        wire=WIRE[lane]+(k-1)*256
        pro=DATA+(0x2a8c if lane else 0x462c)
        cons=DATA+(0x390c if lane else 0x395a)
        widx=DATA+(0x21f4 if lane else 0x3978)
        hostidx=DATA+0x471c+lane*4
        u.mem_write(hd,desc)
        put(u,DATA+0x46e0,0,1)
        for a,v,sz in [(hostidx,n-1,4),(pro,511,2),(cons,511,2),(widx,k-1,2),
                       (DATA+(0x21e8 if lane else 0x2acc),STAGES[lane],4),
                       (DATA+(0x459c if lane else 0x21ec),WFD[lane],4),
                       (DATA+(0x2ab4 if lane else 0x2cf8),WIRE[lane],4),
                       (DATA+(0x46fc if lane else 0x4700),REGS[lane],4),
                       (DATA+0x1f18,0x42000800,4),(DATA+0x1f04,0x42000000,4),
                       (DATA+0x1f08,0x42001000,4),(stage,bus(META[lane]),4),(stage+12,int(busy),1),
                       (wd+4,1<<31,4),(WFD[lane]+4,1<<31,4)]:
            put(u,a,v,sz)
        copies=[]; signals=[]; polled=[]; gd={}; calls=[]; hart=3
        done=0; pending=None; control={}; done_reads=0
        def registers(vm,kind,addr,width,val,unused):
            nonlocal done,pending,done_reads
            require(width==4 and vm.reg_read(rv.UC_RISCV_REG_MSTATUS)&8==0,'Unguarded GDMA register')
            off=addr-GDMA
            if kind==UC_MEM_READ:
                if off==0x204:
                    if pending is not None:
                        done_reads+=1
                        if done_reads==2:
                            ch,src,dst,count=pending
                            vm.mem_write(uncached(dst),bytes(vm.mem_read(uncached(src),count)))
                            copies.append((hart,ch,src,dst,count)); control[ch]=0; done|=1<<ch; pending=None
                    put(vm,addr,done)
                else:
                    require(off in (8,24),'Unexpected GDMA status read')
                    put(vm,addr,control.get(off//16,0))
            elif off==0x204:
                done&=~val
            else:
                ch,field=divmod(off,16)
                require((hart,ch) in ((3,0),(2,1)) and field in (0,4,8),'Unexpected GDMA writer')
                gd[ch,field]=val
                if field==8:
                    require(pending is None and val==(76<<16|0x23),'Wrong normal GDMA transfer')
                    pending=(ch,gd[ch,0],gd[ch,4],val>>16); control[ch]=val; done_reads=0
        u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,registers,begin=GDMA,end=GDMA+4095)
        def watch(vm,pc,sz,unused):
            if pc==CODE+0x4212:
                # Unicorn's mhartid is read-only zero. Supply just this CSR read; execute its real ret.
                require(self.code[0x4212:0x4216]==bytes.fromhex('732540f1'),'Hart-ID read changed')
                vm.reg_write(R[10],hart); vm.reg_write(rv.UC_RISCV_REG_PC,pc+4)
            else: calls.append(pc)
        for addr in (CODE+0x4212,CODE+0xf0c4,CODE+0xe87a,CODE+0x53a6,self.guard):
            u.hook_add(UC_HOOK_CODE,watch,begin=addr,end=addr)
        def io(vm,kind,addr,width,val,unused):
            require(width==4,'Partial ring register access')
            (polled if kind==UC_MEM_READ else signals).append((hart,addr,val))
        for base in (MMIO,REGS[lane]):
            u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,io,begin=base,end=base+4095)
        def execute(at,expected):
            u.reg_write(R[1],STOP); u.reg_write(R[2],0x42003f00); u.reg_write(R[10],lane)
            u.reg_write(rv.UC_RISCV_REG_MSTATUS,8)
            try: u.emu_start(CODE+at,STOP,count=4000)
            except UcError as exc: raise RuntimeError(f'hart {hart}, pc={u.reg_read(rv.UC_RISCV_REG_PC):#x}, {exc}') from exc
            require(u.reg_read(rv.UC_RISCV_REG_PC)==STOP and u.reg_read(R[10])==expected,
                    f'Worker did not return {expected}, hart {hart}, pc={u.reg_read(rv.UC_RISCV_REG_PC):#x}, calls={calls}')
        execute(0xf638,int(not busy))
        if busy:
            require(calls==[CODE+0xf0c4] and not signals and not copies and
                    rd(u,hostidx)==n-1 and rd(u,pro,2)==511 and rd(u,stage+12,1)==1,
                    'Backpressured shared stage was overwritten')
            return dict(group=lane,busy=True,advanced=False)
        expected_txwi=desc[16:92]
        staged_token=int.from_bytes(expected_txwi[34:36],'little')
        require(copies==[(3,0,bus(hd+16),bus(META[lane]),76)] and pending is None and not done and
                signals==[(3,MMIO+0xac+lane*16,0)] and not polled and rd(u,hostidx)==rd(u,pro,2)==0 and
                rd(u,stage+4)==row['dma_addr'] and rd(u,stage+8,2)==staged_token and
                rd(u,stage+10,2)==row['published_length'] and rd(u,stage+12,1)==1 and
                u.mem_read(META[lane],76)==expected_txwi,'Hart 3 staged a different packet')
        hart=2;execute(0xe87a,1)
        dmad=[rd(u,wd+i*4) for i in range(4)]
        require(calls==[CODE+0xf0c4,CODE+0x53a6,self.guard,CODE+0xe87a,CODE+0x53a6,self.guard] and
                copies[-1]==(2,1,bus(META[lane]),bus(wire),76) and len(copies)==2 and
                pending is None and not done and u.mem_read(wire,76)==expected_txwi and
                dmad==[bus(wire),0x004c4048,row['dma_addr'],0] and signals[-1]==(2,REGS[lane]+8,0) and
                len(signals)==2 and not polled and rd(u,stage+12,1)==rd(u,cons,2)==rd(u,widx,2)==0 and
                rd(u,stage+8,2)==0xffff and rd(u,stage+4)==rd(u,stage+10,2)==0,
                f'Hart 2 WFDMA handoff mismatch: dmad={dmad}, calls={calls}, copies={copies}, io={signals}')
        token,spans=host.txp(bytes(u.mem_read(wire,76)),row['form']=='mac-txp')
        require(token==row['token'] and [n for a,n in spans]==row['segments'],'Wire TXP geometry changed')
        return dict(group=lane,full_mapping=row['length'],host_length=row['published_length'],
                    staged_length=row['published_length'],staged_token=staged_token,wire_token=token,
                    gdma=[dict(hart=h,channel=c,size=n) for h,c,s,d,n in copies],wire_txwi=dmad[1]>>16,
                    wire_parser=dmad[1]&0x3fff,wire_txp_length=sum(n for a,n in spans),working_slot_released=True,
                    actual_payload_dma_or_tx_free=False)
