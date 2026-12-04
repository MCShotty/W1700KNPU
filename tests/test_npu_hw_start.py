"""Independent controls for the cold-start transcript and shared RV publication pages."""
import ctypes as C
import importlib.util
import mmap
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

CHECK=Path(__file__).resolve().parents[1]/'research/checkpoints'
SRC=CHECK/'2026-12-04-npu-hw-start'
PRE=CHECK/'2026-12-04-rro-constructor'


def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    return m


class ColdWireTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.audit=module('cold_start_wire_control',SRC/'audit_hw.py')

    def rows(self):
        a=self.audit;r=[0]*64;r[12:16]=[11,12,13,14]
        r[34:46:2]=[0x100000+i*0x20000 for i in range(6)];r[46]=0x340000;r[60]=0x20000000
        rows=[];arena=0x3e810000
        for i,cmd in enumerate(a.commands(r[60],r[34:46:2],r[46])):
            req=[63,1,0x3253434e,2,80,1,296+i,13,14,11,12,*cmd]+[0]*6
            out=req[:];out[2]=0x3252434e
            if cmd[0]>>4==3:
                out[13]=0x457 if cmd[1]==10 else (arena+a.OFFSETS[a.SELECTORS.index(cmd[0]&15)])&0x1fffffff
            rows.append([302+i,struct.pack('<20I',*req).hex(),7,struct.pack('<20I',*out).hex()])
        return r,rows

    def test_complete_includes_both_irq_arms_after_txdone(self):
        r,rows=self.rows();out=self.audit.decode(r,rows)
        self.assertEqual((out['messages'],out['total'],out['complete'],len(out['descriptor_bases'])),(38,339,True,8))
        self.assertEqual([struct.unpack('<20I',bytes.fromhex(v[1]))[11:14] for v in rows[-7:]],
                         [(26,1,512),(26,0,0x200d4590),(16,0,0x200d4580),(18,0,0x200d8560),
                          (31,0,0),(18,24,0),(23,24,0)])

    def test_partial_prefix_cannot_qualify(self):
        r,rows=self.rows()
        self.assertEqual(self.audit.decode(r,rows[:31],False)['complete'],False)
        with self.assertRaisesRegex(ValueError,'Incomplete'):self.audit.decode(r,rows[:31])
        with self.assertRaisesRegex(ValueError,'constructor wire'):
            self.audit.audit([[i+1,'',0,''] for i in range(301)]+rows)

    def test_wrong_lease_callback_base_or_status_fails(self):
        for i,col,word in ((2,1,7),(23,3,13),(31,3,14),(37,3,6)):
            with self.subTest(index=i):
                r,rows=self.rows();v=bytearray.fromhex(rows[i][col]);v[4*word]^=1;rows[i][col]=v.hex()
                with self.assertRaises(ValueError):self.audit.decode(r,rows)
        r,rows=self.rows();rows[0],rows[1]=rows[1],rows[0]
        with self.assertRaisesRegex(ValueError,'command'):self.audit.decode(r,rows)


@unittest.skipUnless(uc,'requires Unicorn')
class EndpointTests(unittest.TestCase):
    def setUp(self):
        self.mod=m=module('dual_pci_window_control',SRC/'pci_window.py')
        self.rv=uc.Uc(uc.UC_ARCH_RISCV,uc.UC_MODE_RISCV32);self.host=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM)
        self.bar=0x20000000;self.host.mem_map(self.bar,0x100000)
        rings={n:dict(bar=a,n=size) for n,a,size in zip(m.RINGS,m.OFFSETS,m.COUNTS)}
        self.p=m.Endpoint(self.host,self.rv,self.bar,rings);self.rv.mem_map(0x1000,4096)
        self.code=struct.pack('<II',0x00052603,0x00b52023)  # lw a2,0(a0); sw a1,0(a0)
        self.rv.mem_write(0x1000,self.code)

    def test_native_read_write_shared_with_stopped_driver(self):
        addr=self.p.cells[0];self.host.mem_write(addr,struct.pack('<I',37))
        self.p.attach((0x10,0,self.bar+0xd4580))
        self.rv.reg_write(rv.UC_RISCV_REG_A0,addr);self.rv.reg_write(rv.UC_RISCV_REG_A1,1535)
        self.rv.emu_start(0x1000,0x1008,count=2)
        self.assertEqual(self.rv.reg_read(rv.UC_RISCV_REG_A2),37)
        self.assertEqual(self.p.result(True)['stores'],[(addr,1535,37)])
        self.assertEqual(self.host.mem_read(addr,4),struct.pack('<I',1535))
        self.p.detach();self.assertEqual(list(self.rv.mem_regions()),[(0x1000,0x1fff,7)])

    def test_partial_sequence_not_counted_or_completed(self):
        self.p.attach((0x1f,0,0))
        try:
            with self.assertRaisesRegex(ValueError,'Incomplete'):self.p.result(True)
            with self.assertRaisesRegex(ValueError,'credit store'):self.p.write(self.rv,0,4,1023,self.p.cells[2])
            with self.assertRaisesRegex(ValueError,'register read'):self.p.read(self.rv,0,2,self.p.cells[2])
            self.assertEqual(self.p.result(False)['stores'],[])
        finally:self.p.detach()

    def test_witness_requires_actual_store_then_guest_readback(self):
        addr=self.p.cells[0];self.p.attach((0x10,0,self.bar+0xd4580));events=[]
        self.p.observe=lambda *event:events.append(event)
        try:
            self.rv.reg_write(rv.UC_RISCV_REG_A0,addr);self.rv.reg_write(rv.UC_RISCV_REG_A1,1535)
            self.rv.emu_start(0x1000,0x1004,count=1);self.assertEqual(events,[])
            self.rv.emu_start(0x1004,0x1008,count=1);self.assertEqual(events,[('store',addr,1535,0)])
            self.host.mem_read(addr,4);self.assertEqual(len(events),1)
            for _ in range(3):self.rv.emu_start(0x1000,0x1004,count=1)
            self.assertEqual(events,[('store',addr,1535,0),('readback',addr,1535,None)])
        finally:self.p.detach()

    def test_existing_mapping_is_not_replaced(self):
        page=self.p.pages[-1];self.rv.mem_map(page,4096,1);self.rv.mem_write(page,b'keep')
        with self.assertRaisesRegex(ValueError,'already mapped'):self.p.attach((0x17,24,0))
        self.assertEqual(self.rv.mem_read(page,4),b'keep');self.assertFalse(self.p.mapped)

    def test_only_declared_empty_precursor_pages_can_bind(self):
        self.p.declared=tuple(self.p.pages)
        for p in self.p.pages:self.rv.mem_map(p,4096,7)
        addr=self.p.cells[0]
        self.rv.mem_write(addr+24,b'diff')
        with self.assertRaisesRegex(ValueError,'Untracked modification'):self.p.attach((0x10,0,self.bar+0xd4580))
        self.rv.mem_write(addr+24,bytes(4))
        self.host.mem_write(addr,struct.pack('<I',11));self.p.attach((0x10,0,self.bar+0xd4580))
        self.rv.reg_write(rv.UC_RISCV_REG_A0,addr);self.rv.reg_write(rv.UC_RISCV_REG_A1,1535)
        self.rv.emu_start(0x1000,0x1008,count=2);self.p.detach()
        self.assertEqual(self.p.result(True)['stores'],[(addr,1535,11)])
        self.assertEqual(self.rv.mem_read(addr,4),self.host.mem_read(addr,4))
        self.p.attach((0x12,24,0));self.rv.emu_start(0x1000,0x1004,count=1);self.p.detach()
        self.assertEqual(self.rv.reg_read(rv.UC_RISCV_REG_A2),1535);self.assertFalse(self.p.result(True)['stores'])
        self.rv.mem_write(addr,b'diff')
        with self.assertRaisesRegex(ValueError,'Untracked modification'):self.p.attach((0x17,24,0))

    def test_selected_provider_probe_and_allocation_failures(self):
        try:probe=module('capture_prefix_oracle',SRC/'platform_probe.py')
        except ImportError as exc:raise unittest.SkipTest(str(exc))
        if not probe.KO.is_file():self.skipTest('requires retained selected provider object')
        cases=probe.verify()['cases']
        self.assertEqual([c['lease_stored'] for c in cases],[True,False,False])
        self.assertEqual([c['return_value'] for c in cases],[None,-12,-12])


@unittest.skipUnless(uc and all(shutil.which(t) for t in ('cc','riscv64-linux-gnu-as','riscv64-linux-gnu-ld','riscv64-linux-gnu-objcopy')),
                     'requires Unicorn development bundle and native/RV32 toolchains')
class PublicationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        lib=Path(uc.__file__).resolve().parent
        if not (lib/'include/unicorn/unicorn.h').is_file() or not (lib/'lib/libunicorn.so.2').is_file():
            raise unittest.SkipTest('requires matching Unicorn development bundle')
        tmp=tempfile.TemporaryDirectory();cls.addClassCleanup(tmp.cleanup);p=Path(tmp.name)
        for cmd in (['cc','-std=c11','-O2','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(PRE),
                     '-I'+str(lib/'include'),SRC/'fast_publish.c','-L'+str(lib/'lib'),'-l:libunicorn.so.2','-o',p/'obs.so'],
                    ['riscv64-linux-gnu-as','-march=rv32im','-mabi=ilp32',PRE/'observer-control.S','-o',p/'ctrl.o'],
                    ['riscv64-linux-gnu-ld','-m','elf32lriscv','-Ttext=0x1000','-e','control','-o',p/'ctrl',p/'ctrl.o'],
                    ['riscv64-linux-gnu-objcopy','-O','binary','-j','.text',p/'ctrl',p/'ctrl.bin']):
            subprocess.run(cmd,check=True)
        cls.code=(p/'ctrl.bin').read_bytes();cls.obs=module('rro_shared_control',PRE/'observe.py')
        cls.lib=C.CDLL(str(p/'obs.so'));cls.lib.watch_publication.restype=C.c_int
        cls.lib.watch_publication.argtypes=[C.c_void_p,C.POINTER(cls.obs.Scope),C.c_uint32,C.c_uint32,C.c_void_p,C.c_size_t]

    def run_window(self,n,code,expected):
        u=uc.Uc(uc.UC_ARCH_RISCV,uc.UC_MODE_RISCV32)
        peer=uc.Uc(uc.UC_ARCH_RISCV,uc.UC_MODE_RISCV32);base=0x10000;table=0x2038
        with mmap.mmap(-1,n) as buf:
            ptr=C.addressof(C.c_char.from_buffer(buf))
            u.mem_map_ptr(base,n,3,ptr);peer.mem_map_ptr(base,n,3,ptr)
            u.mem_map(0x1000,4096,5);u.mem_map(0x2000,4096,3);u.mem_map(0x4000,4096,1)
            u.mem_write(0x1000,code);u.mem_write(table+4,b'keep')
            for reg,val in [(rv.UC_RISCV_REG_A0,table),(rv.UC_RISCV_REG_A1,base),
                            (rv.UC_RISCV_REG_A2,n),(rv.UC_RISCV_REG_RA,0x1800)]:u.reg_write(reg,val)
            st=self.obs.Scope();st.table,st.base,st.bytes,st.count=table,base,n,3
            for i,span in enumerate([(0x1000,0x1000+len(code),5),(table,table+4,3),(base,base+n,3)]):
                st.spans[i]=self.obs.Span(*span)
            before=list(u.mem_regions())
            rc=self.lib.watch_publication(u._uch,C.byref(st),0x1000,0x1800,ptr,n)
            self.assertEqual((rc,st.fault,st.cursor),expected)
            self.assertEqual(sorted(u.mem_regions()),sorted(before));self.assertEqual(u.mem_read(table+4,4),b'keep')
            if not st.fault:
                self.assertEqual(bytes(peer.mem_read(base,n)),struct.pack('<II',0,0xff000000)*(n//8))
                self.assertEqual(u.reg_read(rv.UC_RISCV_REG_PC),0x1800)
            peer.mem_write(base,b'live');self.assertEqual(u.mem_read(base,4),b'live')
            u.mem_write(base,b'back');self.assertEqual(peer.mem_read(base,4),b'back')
            u.mem_unmap(base,n);peer.mem_unmap(base,n)

    def test_full_element_and_session_keep_shared_backing(self):
        for n,count in ((65536,49155),(8192,2051)):
            with self.subTest(size=n):self.run_window(n,self.code,(0,0,count))

    def test_wrong_first_table_direction_stops_without_publication(self):
        self.run_window(8192,struct.pack('<II',0x00052283,0x00008067),(0,4,0))


if __name__=='__main__':unittest.main()
