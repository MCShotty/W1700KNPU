"""Exercise the observer on harmless synthetic RV32 loads/stores, without firmware."""
import ctypes
import importlib.util
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

try:
    import unicorn as uc
    from unicorn import riscv_const as rv
except ImportError:
    uc=None

SRC=Path(__file__).resolve().parents[1]/'research/checkpoints/2026-12-04-rro-constructor'


@unittest.skipUnless(uc and shutil.which('cc'),'requires Unicorn and a C compiler')
class RroObserverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec=importlib.util.spec_from_file_location('rro_scope_for_test',SRC/'observe.py')
        mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);cls.obs=mod
        ucroot=Path(uc.__file__).resolve().parent
        if not (ucroot/'include/unicorn/unicorn.h').is_file() or not (ucroot/'lib/libunicorn.so.2').is_file():
            raise unittest.SkipTest('requires a matching Unicorn development bundle')
        cls.tmp=tempfile.TemporaryDirectory();cls.addClassCleanup(cls.tmp.cleanup)
        path=Path(cls.tmp.name)/'observe.so'
        subprocess.run(['cc','-O2','-Wall','-Werror','-shared','-fPIC','-I'+str(ucroot/'include'),
                        SRC/'observe.c','-L'+str(ucroot/'lib'),'-l:libunicorn.so.2','-o',path],check=True)
        cls.lib=mod.library(path)

    def example(self,insns,spans,kind=None):
        u=uc.Uc(uc.UC_ARCH_RISCV,uc.UC_MODE_RISCV32)
        for a in (0x1000,0x2000,0x4000,0x5000):u.mem_map(a,4096)
        u.mem_write(0x1000,struct.pack('<'+'I'*len(insns),*insns))
        u.reg_write(rv.UC_RISCV_REG_A0,0x2000);u.reg_write(rv.UC_RISCV_REG_A1,0x4000)
        st=self.obs.Scope()
        for i,span in enumerate(spans):st.spans[i]=self.obs.Span(*span)
        st.count=len(spans)
        if kind:st.table,st.base,st.bytes=0x2000,0x4000,kind
        rc=self.lib.watch_run(u._uch,ctypes.byref(st),0x1000,0x1000+4*len(insns))
        self.assertEqual(rc,0)
        return st,u

    def test_metadata_read_and_write(self):
        st,u=self.example([0x00b52023,0x00052603],[(0x1000,0x1008,5),(0x2000,0x2004,3)])
        self.assertEqual((st.fault,st.cursor,u.reg_read(rv.UC_RISCV_REG_A2)),(0,0,0x4000))
        self.assertGreater(st.blocks,0)

    def test_write_needs_full_writable_span(self):
        for right,mode in ((0x2003,3),(0x2004,1)):
            st,_=self.example([0x00b52023],[(0x1000,0x1004,5),(0x2000,right,mode)])
            self.assertEqual((st.fault,st.bad_addr,st.bad_size),(2,0x2000,4))

    def test_no_execution_on_data_span(self):
        st,_=self.example([0x00000013],[(0x1000,0x1004,3)])
        self.assertEqual(st.fault,1)

    def test_publication_starts_with_correlated_table_write_and_read(self):
        spans=[(0x1000,0x100c,5),(0x2000,0x2004,3),(0x4000,0x6000,3)]
        for n in (65536,8192):
            st,_=self.example([0x00b52023,0x00052603],spans,n)
            self.assertEqual((st.fault,st.cursor),(0,2))
            st,_=self.example([0x00052603],spans,n)
            self.assertEqual((st.fault,st.cursor),(4,0))

    def test_cold_watchers_restored_in_order(self):
        trace=self.obs.Hooks();events=[]
        with trace.capture:
            u=uc.Uc(uc.UC_ARCH_RISCV,uc.UC_MODE_RISCV32);u.mem_map(0x1000,4096)
            u.mem_write(0x1000,bytes.fromhex('13000000'))
            for i in (1,2):
                u.hook_add(uc.UC_HOOK_CODE,lambda *_,i=i:events.append(i),begin=0x1000,end=0x1000)
        trace.bind(u)
        for watching in (True,False,True):
            if not watching:trace.suspend()
            u.emu_start(0x1000,0x1004)
            if not watching:trace.restore()
        self.assertEqual(events,[1,2,1,2])

    @unittest.skipUnless(shutil.which('riscv64-linux-gnu-as') and shutil.which('riscv64-linux-gnu-ld')
                         and shutil.which('riscv64-linux-gnu-objcopy'),'requires RV32 binutils')
    def test_complete_element_and_session_sequences(self):
        folder=Path(self.tmp.name);obj=folder/'control.o';elf=folder/'control.elf';raw=folder/'control.bin'
        for cmd in (['riscv64-linux-gnu-as','-march=rv32im','-mabi=ilp32','-o',obj,SRC/'observer-control.S'],
                    ['riscv64-linux-gnu-ld','-m','elf32lriscv','-Ttext=0x1000','-e','control','-o',elf,obj],
                    ['riscv64-linux-gnu-objcopy','-O','binary','-j','.text',elf,raw]):
            subprocess.run(cmd,check=True)
        code=raw.read_bytes()
        for n,total in ((65536,49155),(8192,2051)):
            u=uc.Uc(uc.UC_ARCH_RISCV,uc.UC_MODE_RISCV32)
            u.mem_map(0x1000,4096);u.mem_map(0x2000,4096);u.mem_map(0x4000,n)
            u.mem_write(0x1000,code)
            for reg,v in [(rv.UC_RISCV_REG_A0,0x2000),(rv.UC_RISCV_REG_A1,0x4000),
                          (rv.UC_RISCV_REG_A2,n),(rv.UC_RISCV_REG_RA,0x1800)]:u.reg_write(reg,v)
            st=self.obs.Scope();st.table,st.base,st.bytes,st.count=0x2000,0x4000,n,3
            for i,t in enumerate([(0x1000,0x1000+len(code),5),(0x2000,0x2004,3),(0x4000,0x4000+n,3)]):
                st.spans[i]=self.obs.Span(*t)
            rc=self.lib.watch_run(u._uch,ctypes.byref(st),0x1000,0x1800)
            self.assertEqual((rc,st.fault,st.cursor,u.reg_read(rv.UC_RISCV_REG_PC)),(0,0,total,0x1800))
            self.assertEqual(bytes(u.mem_read(0x4000,n)),struct.pack('<II',0,0xff000000)*(n//8))
        symbols=subprocess.check_output(['riscv64-linux-gnu-nm',elf],text=True).splitlines()
        entry,=[int(row.split()[0],16) for row in symbols if row.split()[-1]=='reset_control']
        n=8192
        for table_value,want_fault in ((0x4000,0),(0x6000,4)):
            u=uc.Uc(uc.UC_ARCH_RISCV,uc.UC_MODE_RISCV32)
            u.mem_map(0x1000,4096);u.mem_map(0x2000,4096);u.mem_map(0x4000,65536)
            u.mem_write(0x1000,code);u.mem_write(0x2000,struct.pack('<I',table_value))
            u.mem_write(0x4000,b'Q'*65536)
            for reg,v in [(rv.UC_RISCV_REG_A0,0x2000),(rv.UC_RISCV_REG_A1,0x6000),
                          (rv.UC_RISCV_REG_A2,n),(rv.UC_RISCV_REG_RA,0x1800)]:u.reg_write(reg,v)
            st=self.obs.Scope();st.table,st.base,st.bytes,st.count=0x2000,0x6000,n,3
            st.reset_delta_plus_one=8193
            for i,t in enumerate([(0x1000,0x1000+len(code),5),(0x2000,0x2004,1),(0x6000,0x8000,3)]):
                st.spans[i]=self.obs.Span(*t)
            rc=self.lib.watch_run(u._uch,ctypes.byref(st),entry,0x1800)
            self.assertEqual((rc,st.fault,st.cursor),(0,want_fault,0 if want_fault else 2050))
            if not want_fault:
                self.assertEqual(bytes(u.mem_read(0x4000,65536)),b'Q'*8192+(b'Q'*7+b'\xff')*1024+b'Q'*49152)


if __name__=='__main__':unittest.main()
