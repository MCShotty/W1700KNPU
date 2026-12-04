"""Keep the complete boot model outside the actual linked RRO mailbox function."""
import ctypes as C
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

from unicorn import Uc
from unicorn import riscv_const as rv


class Span(C.Structure):
    _fields_ = [(k,C.c_uint32) for k in ('lo','hi','mode')]


class Scope(C.Structure):
    _fields_ = [('spans',Span*32),*[(k,C.c_uint32) for k in
        ('count','table','base','bytes','cursor','fault','bad_addr','bad_size','reset_delta_plus_one')],
        ('halfwords',C.c_uint64),('blocks',C.c_uint64)]


def library(path):
    lib=C.CDLL(str(path))
    lib.watch_run.argtypes=[C.c_void_p,C.POINTER(Scope),C.c_uint32,C.c_uint32]
    lib.watch_run.restype=C.c_int
    return lib


class Hooks:
    def __init__(self):
        self.calls={}; self.handles=[]
        original=Uc.hook_add
        def add(cpu,*args,**kw):
            handle=original(cpu,*args,**kw)
            self.calls[cpu,handle]=(args,kw)
            return handle
        self.capture=patch.object(Uc,'hook_add',add)

    def bind(self,cpu):
        self.cpu=cpu
        self.handles=[(h,*args) for (u,h),args in self.calls.items() if u is cpu and h in cpu._callbacks]
        assert {h for h,_,_ in self.handles}==set(cpu._callbacks) and self.handles

    def suspend(self):
        assert set(self.cpu._callbacks)=={h for h,_,_ in self.handles}
        for h,_,_ in self.handles:self.cpu.hook_del(h)

    def restore(self):
        assert not self.cpu._callbacks
        self.handles=[(self.cpu.hook_add(*a,**k),a,k) for _,a,k in self.handles]


class Observer:
    def __init__(self,st,peer,manifest,lib,hooks):
        self.st,self.peer,self.lib,self.hooks=st,peer,lib,hooks
        self.mem,self.cpu=peer.h,peer.h.cpu
        self.code=[]
        sy={}
        for name in ('base','rro-wire'):
            path=st._dma.PAIR/'logical/checked-pair/components'/Path(manifest['components'][name]['path']).name
            st.g.j.checked(path,manifest['components'][name]['sha256'])
            with path.open('rb') as fd:
                sy.update({s.name:s['st_value'] for s in st.l.ELFFile(fd).get_section_by_name('.symtab').iter_symbols()
                           if s.name and s['st_shndx']!='SHN_UNDEF'})
        self.start=sy['npu_emulation_rro_mailbox'];self.broker=sy['npu_emulation_rro_session_state']
        self.stack=(st.STACK_TOPS[0]-0x4000,st.STACK_TOPS[0])
        self.spans=[(*self.stack,3),(self.broker,self.broker+30588,3)]
        for name,n,mode in [('npu_emulation_admission_state',44,3),('npu_emulation_barrier_state',104,1),
                ('npu_emulation_control_v2_state',20,3),('npu_emulation_bootstrap_state',80,1),
                ('npu_emulation_cold_setup_state',412,1),('last_extent',4,3)]:
            a=sy[name];self.spans.append((a,a+n,mode))
        a=st.g.alias(st.hc.DMA);self.spans.append((a,a+256,3))
        for s in manifest['sections']:
            if s['component'] not in ('base','rro-wire') or s['flags']&1:continue
            a,z=s['start'],s['end']
            st.need(sha256(self.cpu.mem_read(a,z-a)).hexdigest()==s['sha256'],'Unexpected code/rodata')
            if s['flags']&4:self.code.append((a,z))
            self.spans.append((a,z,5 if s['flags']&4 else 1))
        self.table=self.base=self.size=self.reset_delta_plus_one=0;self.history=[]

    def run(self,pc,stops):
        s=self.st;u=self.cpu;mem=self.mem;start=self.start
        s.need(pc==s.DISPATCH and not stops,'Wrong RRO dispatch entry')
        mem.stops=set();mem.stop=None;mem.skip_once=None
        u.emu_start(pc,start,timeout=30000000,count=3000000)
        ra=u.reg_read(rv.UC_RISCV_REG_RA);sp=u.reg_read(rv.UC_RISCV_REG_SP);status=u.reg_read(rv.UC_RISCV_REG_MSTATUS)
        s.need(u.reg_read(self.peer.rvpc)==start and ra==0x840447aa and
               self.stack[0]<=sp<self.stack[1] and not status&8,'Wrong native IRQ mailbox frame: '+hex(ra))
        state=Scope();state.table,state.base,state.bytes=self.table,self.base,self.size
        state.reset_delta_plus_one=self.reset_delta_plus_one
        spans=self.spans+([(self.table,self.table+4,1 if self.reset_delta_plus_one else 3),
                           (self.base,self.base+self.size,3)] if self.size else [])
        for i,t in enumerate(spans):state.spans[i]=Span(*t)
        state.count=len(spans)
        self.hooks.suspend()
        try:
            rc=self.lib.watch_run(u._uch,C.byref(state),start,ra)
        finally:self.hooks.restore()
        expected=2050 if self.reset_delta_plus_one else 0 if not self.size else 2051 if self.size==8192 else 49155
        actual=(rc,state.fault,hex(state.bad_addr),state.bad_size,state.cursor,hex(u.reg_read(self.peer.rvpc)))
        s.need(rc==state.fault==0 and state.cursor==expected and state.blocks and u.reg_read(self.peer.rvpc)==ra
               and u.reg_read(rv.UC_RISCV_REG_SP)==sp and u.reg_read(rv.UC_RISCV_REG_MSTATUS)==status,
               'Native RRO interval did not return: '+str(actual))
        self.history.append((state.cursor,state.blocks,state.halfwords))
        u.emu_start(ra,s.RV_END,timeout=30000000,count=3000000)
        s.need(u.reg_read(self.peer.rvpc)==s.RV_END,'Original IRQ dispatcher failed to return')
        return s.RV_END
