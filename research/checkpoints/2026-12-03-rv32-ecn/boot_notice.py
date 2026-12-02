"""Check what the v08 core-zero boot notice means, without equating it with multi-hart readiness."""
import argparse
import json
from pathlib import Path
import struct

from capstone import Cs,CS_ARCH_RISCV,CS_MODE_RISCV32,CS_MODE_RISCVC
from unicorn import UC_HOOK_MEM_READ,UC_PROT_READ,UC_PROT_WRITE
from unicorn import riscv_const as reg
from carrier_ecn import CODE,STACK,REGISTER,Image,need,sha

FLAG=0x1ec0c19c
MAGIC=0x4321
BOOT={'v03':(0x1a2e8,0x4212,(0x5296,0x4e76,0xe330),0x190),
      'v08':(0x1af98,0x429e,(0x532a,0x4f0a,0xe9c2),0x1bc)}


class Boot(Image):
    def __init__(self,folder,kind):
        super().__init__(folder,kind)
        table,csr,helpers,end=BOOT[kind]
        self.getter=CODE+csr;self.helpers=tuple(CODE+n for n in helpers);self.kind=kind
        need(self.code[csr:csr+4]==bytes.fromhex('732540f1'),'Not the mhartid CSR read')
        self.uc.mem_map(FLAG&~4095,4096,UC_PROT_READ|UC_PROT_WRITE)
        self.uc.hook_add(UC_HOOK_MEM_READ,self.on_status_read,begin=FLAG,end=FLAG+3)
        dis=Cs(CS_ARCH_RISCV,CS_MODE_RISCV32|CS_MODE_RISCVC);dis.detail=True
        self.entry=[]
        for displacement in struct.unpack_from('<8i',self.code,table):
            at=table+displacement;op=next(dis.disasm(self.code[at:at+4],CODE+at))
            need(op.mnemonic in ('c.jal','jal'),'Unexpected per-hart dispatch instruction')
            self.entry.append(op.address+op.operands[-1].imm)
        need(len(set(self.entry))==8 and self.entry[0]==CODE+0x164,'Wrong core-zero entry')
        self.body_sha=sha(self.code[0x164:end])

    def on_code(self,uc,addr,size,user):
        if addr==self.getter:
            self.executed.add(addr);self.trace.append(('hart',self.hart))
            # Unicorn's mhartid is hardwired to zero. Supply just this CSR read; execute its real return.
            uc.reg_write(REGISTER[10],self.hart);uc.reg_write(reg.UC_RISCV_REG_PC,addr+4)
        elif addr in self.helpers:
            self.executed.add(addr);self.trace.append(('init',self.helpers.index(addr)))
            uc.reg_write(REGISTER[10],0);uc.reg_write(reg.UC_RISCV_REG_PC,uc.reg_read(REGISTER[1]))
        else:
            super().on_code(uc,addr,size,user)
            if addr==self.logger:self.trace.append(('log',self.logs[-1]))

    def on_write(self,uc,kind,addr,size,value,user):
        super().on_write(uc,kind,addr,size,value,user)
        if addr==FLAG:
            need(size==4,'Unexpected notice width')
            self.trace.append(('write',value))

    def on_status_read(self,uc,kind,addr,size,value,user):
        need(addr==FLAG and size==4,'Unexpected notice read')
        if self.forced is not None:self.put(FLAG,self.forced)
        self.trace.append(('read',self.rd(FLAG)))

    def select(self,hart):
        self.hart=hart;self.trace=[];self.forced=None
        self.call(CODE+0x104,stops=self.entry)
        need(self.trace==[('hart',hart)] and self.end==self.entry[hart],'Wrong live hart selection')
        return self.end-CODE

    def check(self,initial,forced):
        self.put(FLAG,initial);self.hart=0;self.trace=[];self.forced=forced
        rc=self.call(CODE+0x104)
        seen=self.rd(FLAG);observe=MAGIC if forced is None else forced
        foreign=[(a,s,v) for a,s,v in self.writes if not STACK<=a<STACK+4096]
        if self.kind=='v08':
            expected=['hart','init','init','log','write','read','log','init','log']
            need([k for k,_ in self.trace]==expected and self.trace[3][1]==('NPU boot successfully flag = %d',0) and
                 self.trace[4:6]==[('write',MAGIC),('read',observe)] and
                 self.trace[6][1]==('flag = %d, set flag to tell cpu...',observe) and seen==observe and
                 foreign==[(FLAG,4,MAGIC)],'Core-zero status publication or readback differs')
        else:
            expected=['hart','init','init','init','log']
            need([k for k,_ in self.trace]==expected and seen==initial and not foreign,'Predecessor emitted a boot flag')
        need(rc==0 and [i for k,i in self.trace if k=='init']==[0,1,2],'Did not return through core-zero body')
        return dict(initial=initial,forced_readback=forced,final_register=seen,later_init_reached=True,returned=rc)


def run(official,carrier):
    results={}
    for kind,root in [('v03',official),('v08',carrier)]:
        image=Boot(root,kind);entries=[image.select(i) for i in range(8)]
        cases=[image.check(initial,forced) for initial in (0,0x1111,MAGIC)
               for forced in ((None,0) if kind=='v08' else (None,))]
        results[kind]=dict(table_selections=entries,core0_body_sha256=image.body_sha,cases=cases)
    return dict(images=results,observed_register=hex(FLAG),write_value=hex(MAGIC),hart_csr_modeled=True,
                initialization_helpers_modeled=True,register_modeled=True,full_boot_executed=False,
                all_harts_ready_verified=False,hardware=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('official',type=Path);p.add_argument('carrier',type=Path)
    a=p.parse_args();print(json.dumps(run(a.official,a.carrier),indent=2))
