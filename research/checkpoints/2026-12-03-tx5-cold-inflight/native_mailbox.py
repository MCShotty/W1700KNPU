"""Bound the native Unicorn observer to the published RRO code and enrolled DMA ranges."""
import ctypes as ct
from contextlib import contextmanager

from inputs import j, rpc, ADM, alias, need
from test_firmware_mailbox_dispatch import MBOX, DISPATCH
from unicorn import UC_HOOK_CODE
from unicorn import riscv_const as rv

SPAN = ct.c_uint32 * 2
U32 = ct.c_uint32
U64 = ct.c_uint64


class Scope(ct.Structure):
    _fields_=[(n,U32) for n in ('request','pool','adm','broker','veneer','binding','lo_sp','hi_sp','table','pointer','base','bytes','retire')]+[
        ('executable',SPAN*12),('writable',SPAN*12)]


class Counts(ct.Structure):
    _fields_=[(n,U64) for n in ('blocks','veneer','binding','request_reads','request_writes','table_reads','table_writes',
                                'dma_reads','dma_writes','ack_writes','ack_reads','response_writes','plic_completions','retire')]+[
        (n,U32) for n in ('fault','address','pc','min_sp')]


class CloseGuest(j.Joint):
    def install_memory_hook(self,kind,cb):
        handle=super().install_memory_hook(kind,cb)
        if not hasattr(self,'broad'):self.broad=[]
        self.broad.append([kind,cb,handle])
        return handle

    @contextmanager
    def watched(self,lib):
        cpu=self.cpu;s=self.scope;data=ct.c_void_p()
        need(len(self.broad)==2,'Unknown boot memory observers')
        cpu.hook_del(self.instruction_hook);cpu.hook_del(self.callback_hook)
        for _,_,handle in self.broad:cpu.hook_del(handle)
        lib.watch_begin.argtypes=[ct.c_void_p,ct.POINTER(Scope),ct.POINTER(ct.c_void_p)]
        lib.watch_scope.argtypes=[ct.c_void_p,ct.POINTER(Scope)]
        lib.watch_read.argtypes=[ct.c_void_p,ct.POINTER(Counts)]
        lib.watch_end.argtypes=[ct.c_void_p]
        need(lib.watch_begin(cpu._uch,ct.byref(s),ct.byref(data))==0,'Cannot bind bounded native observer')
        self.native=(lib,data)
        try:yield
        finally:
            lib.watch_end(data);self.native=None
            for row in self.broad:row[2]=cpu.hook_add(row[0],row[1])
            self.instruction_hook=cpu.hook_add(UC_HOOK_CODE,self.code_hook)
            self.callback_hook=cpu.hook_add(UC_HOOK_CODE,self.native_callback)

    def rro_rpc(self,wire,scope=(0,0,0,0),address=None):
        need(len(wire)==256 and self.native,'Invalid RRO mailbox run')
        s=self.scope;lib,native=self.native
        s.table,s.pointer,s.base,s.bytes=scope;counts=Counts();lib.watch_scope(native,ct.byref(s))
        cpu=self.cpu;old=cpu.context_save()
        self.hart=0;self.request_reads.clear()
        self.cpu.mem_write(self.request_alias,wire)
        self.put32(MBOX+0x30,self.request_address if address is None else address)
        self.put32(MBOX+0x34,256);self.put32(MBOX+0x3c,1)
        try:
            cpu.reg_write(j.R[2],s.hi_sp);cpu.reg_write(j.R[1],j.END);cpu.reg_write(rv.UC_RISCV_REG_MSTATUS,0)
            for i,r in enumerate(j.R[10:18]):cpu.reg_write(r,8 if i==0 else 0)
            cpu.emu_start(DISPATCH,j.END,count=rpc.RPC_INSTRUCTIONS,timeout=rpc.RPC_TIMEOUT_US)
            lib.watch_read(native,ct.byref(counts))
            need(not counts.fault,f'Observer rejected {counts.fault} at {counts.address:#x}, PC {counts.pc:#x}')
            need(cpu.reg_read(rv.UC_RISCV_REG_PC)==j.END and cpu.reg_read(j.R[2])==s.hi_sp and
                 not cpu.reg_read(rv.UC_RISCV_REG_MSTATUS) and counts.blocks>0,'Unbalanced or incomplete native mailbox')
            return self.get32(MBOX+0x3c),bytes(cpu.mem_read(self.request_alias,256)),counts
        finally:cpu.context_restore(old)

    def allow(self,manifest):
        s=Scope();self.scope=s;s.request=s.pool=self.request_alias;s.adm=ADM;s.broker=self.broker
        s.veneer=rpc.MAILBOX_VENEER;s.binding=self.syms['npu_emulation_rro_mailbox'];s.retire=self.syms['npu_rro_retirement_begin']
        s.lo_sp=j.STACK_TOPS[0]-0x4000;s.hi_sp=j.STACK_TOPS[0]-0x1000
        code=[(j.CODE,j.raw.image.ORIGINAL_CODE_BYTES)]+[(r['start'],r['end']-r['start']) for r in manifest['sections']
                        if r['flags']&4 and r['component'] in ('base','rro-wire')]
        writes=[(s.lo_sp,0x4000),(ADM,44),(j.STATE,104),(j.SESSION,20),(self.rv.symbols['npu_emulation_cold_setup_state'],412)]
        writes +=[(r['start'],r['end']-r['start']) for r in manifest['sections'] if r['component']=='rro-wire' and r['flags']&1]
        for dest,spans in ((s.executable,code),(s.writable,writes)):
            need(len(spans)<len(dest),'Observer range budget exceeded')
            for i,(a,n) in enumerate(spans):dest[i][:]=a,n



def map_span(h,dma,n,*,prefix=False):
    a=alias(dma);size=(n+4095)&~4095
    need(a%4096==0 and n>0 and h.request_alias<=a<a+size<=h.request_alias+(16<<20),'Invalid coherent extent')
    existing=list(h.cpu.mem_regions());runs=[];pages=range(a,a+size,4096)
    for page in pages:
        need(page not in h.bound_pages,'Repeated modeled allocation')
        overlaps=[(lo,hi) for lo,hi,_ in existing if lo<=page+4095 and page<=hi]
        if overlaps:
            need(prefix and h.request_alias<=page<h.request_alias+8192 and len(overlaps)==1 and
                 overlaps[0][0]<=page and page+4095<=overlaps[0][1],'Unrelated live mapping')
        elif runs and runs[-1][0]+runs[-1][1]==page:runs[-1][1]+=4096
        else:runs.append([page,4096])
    # One map per fresh contiguous extent; preserve the per-page ownership check.
    for start,length in runs:h.cpu.mem_map(start,length)
    h.bound_pages.update(pages)
    need(not any(h.cpu.mem_read(a,n)),'Nonempty newly mapped coherent allocation')
    return a
