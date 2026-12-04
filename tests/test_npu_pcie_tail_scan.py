"""Differential controls for the actual RV32 readback loop, not a substitute boot."""
import ctypes as C
from hashlib import sha256
import importlib.util
import json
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

ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/'research/checkpoints/2026-12-04-pcie-tail-credits'
PAIR=ROOT/'.local/npu-build-scratch/native-c2/dec03-r38728-cold-probe/pair-main-a/logical/checked-pair'
PRE,POST,FAIL,READER,OWNER,PLAN=0x840d4e9a,0x840d5104,0x840d4e64,0x840d5124,0x840d8674,0x840ddb40
RING,CHECK,PKT,TEMP,SKB,IDS,SP=0x43020000,0x50c00000,0x91000000,0x3e820000,0x3e830000,0x3e8adc70,0x3e910e00


class B(C.Structure):
    _fields_=[(n,C.c_uint32) for n in ('event','check','packet','temp','skb','lo','hi')]


class S(C.Structure):
    _fields_=[(n,C.c_uint64) for n in ('attempted','native','translated','fallback','words','misses')]+[
              ('bad',C.c_uint32),('pending',C.c_uint32)]

class G(C.Structure):
    _fields_=[(n,C.c_uint64) for n in ('native','translated','refused')]+[(n,C.c_uint32) for n in ('pending','expected','sp','ra')]


@unittest.skipUnless(uc and all(shutil.which(s) for s in ('cc','riscv64-linux-gnu-as','riscv64-linux-gnu-ld',
    'riscv64-linux-gnu-objcopy')) and (PAIR/'CODE.bin').is_file(),'requires selected private pair, Unicorn and binutils')
class LoopTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory();cls.addClassCleanup(tmp.cleanup);p=Path(tmp.name)
        spec=importlib.util.spec_from_file_location('build_cold_scan',SRC/'build_scan.py')
        m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);m.build(p)
        cls.lib=C.CDLL(str(p/'scan.so'));cls.lib.start_scan.argtypes=[C.c_void_p,C.POINTER(B)]
        cls.lib.start_scan.restype=C.c_void_p;cls.lib.end_scan.argtypes=[C.c_void_p,C.c_void_p]
        cls.lib.scan_stats.argtypes=[C.c_void_p,C.POINTER(S)]
        cls.lib.watch_geometry.argtypes=[C.c_void_p,C.c_void_p];cls.lib.geometry_stats.argtypes=[C.c_void_p,C.POINTER(G)]
        for cmd in (['riscv64-linux-gnu-as','-march=rv32im','-mabi=ilp32',SRC/'reader-control.S','-o',p/'r.o'],
                    ['riscv64-linux-gnu-ld','-m','elf32lriscv','--no-relax','-Ttext='+hex(READER),'-e','read_word','-o',p/'r',p/'r.o'],
                    ['riscv64-linux-gnu-objcopy','-O','binary','-j','.text',p/'r',p/'r.bin']):
            subprocess.run(cmd,check=True)
        cls.raw=(PAIR/'CODE.bin').read_bytes();cls.reader=(p/'r.bin').read_bytes()
        if sha256(cls.raw).hexdigest()!=json.loads((PAIR/'manifest.json').read_bytes())['code']['sha256']:
            raise ValueError('Unexpected raw pair')

    def setUp(self):
        u=self.u=uc.Uc(uc.UC_ARCH_RISCV,uc.UC_MODE_RISCV32)
        u.mem_map(0x84000000,0x200000);u.mem_write(0x84000000,self.raw);u.mem_write(READER,self.reader)
        for a,n in ((RING,8192),(CHECK,16384),(TEMP,4096),(SKB,57344),(IDS&~4095,8192),
                    (0x3e901000,0x4000),(SP&~4095,4096)):u.mem_map(a,n,3)
        p=bytearray(136)
        for off,v in ((76,0x90c00000),(84,PKT),(116,RING+0x40000000),(124,IDS),(128,TEMP),(132,SKB)):
            struct.pack_into('<I',p,off,v)
        state=bytearray(13512);struct.pack_into('<II',state,0,0x31445443,1);state[64:200]=p
        occupied=list(range(0,4096,2));used=set(occupied);free=[i for i in range(8192) if i not in used]
        ids=list(range(2560,3072));struct.pack_into('<512I',state,2248,*ids)
        struct.pack_into('<2048I',state,4296,*occupied)
        for i in occupied:state[12488+i//8]|=1<<(i%8)
        u.mem_write(OWNER,bytes(state));u.mem_write(PLAN,bytes(p))
        u.mem_write(IDS,struct.pack('<512H',*ids));u.mem_write(TEMP,struct.pack('<2048H',*occupied))
        u.mem_write(CHECK,struct.pack('<8192H',*(3 if i in used else 0 for i in range(8192))))
        u.mem_write(SKB,struct.pack('<8192H',*(occupied+free)))
        u.mem_write(RING,b''.join(struct.pack('<IIII',((PKT+2048*i)&0x3fffffff)+0x80000080,0x07000100,0,0) for i in ids))
        for a,n,v in ((0x3e902a7c,2,512),(0x3e902cf4,4,IDS),(0x3e901bb4,2,2048),(0x3e901b94,2,0),
                      (0x3e903974,4,0),(0x3e9046fa,1,1),(SP+80,4,OWNER)):u.mem_write(a,v.to_bytes(n,'little'))
        self.handle=cls_handle=self.lib.start_scan(u._uch,C.byref(B(RING,CHECK,PKT,TEMP,SKB,SP&~4095,(SP&~4095)+4096)))
        self.assertTrue(cls_handle);self.addCleanup(self.lib.end_scan,u._uch,cls_handle)
        self.stop=u.hook_add(uc.UC_HOOK_CODE,lambda vm,*_:vm.emu_stop(),begin=FAIL,end=FAIL)

    def sweep(self,plan=PLAN):
        u=self.u
        for reg,v in ((rv.UC_RISCV_REG_SP,SP),(rv.UC_RISCV_REG_S5,READER),(rv.UC_RISCV_REG_S6,1),
                      (rv.UC_RISCV_REG_S7,plan),(rv.UC_RISCV_REG_S8,OWNER)):u.reg_write(reg,v)
        u.emu_start(PRE,POST+4,count=1500000,timeout=3000000)
        z=S();self.lib.scan_stats(self.handle,C.byref(z));self.assertEqual(z.bad,0)
        return u.reg_read(rv.UC_RISCV_REG_PC),z

    def test_first_sweep_runs_native_and_subsequent_sweep_rechecks_live_bytes(self):
        pc,z=self.sweep();self.assertEqual((pc,z.native,z.translated),(POST+4,1,0))
        self.u.mem_write(SP+24,b'old!')
        pc,z=self.sweep();self.assertEqual((pc,z.words,z.translated,z.pending),(POST+4,20998,1,0))
        self.assertEqual(struct.unpack('<I',self.u.mem_read(SP+24,4)),(1,))
        for addr in (RING+8176,IDS+1000,TEMP+4094,CHECK+16382,SKB+16382,0x3e902a7c,0x3e902cf4,
                     0x3e901bb4,0x3e901b94,0x3e903974,0x3e9046fa):
            original=self.u.mem_read(addr,1)[0];self.u.mem_write(addr,bytes([original^1]))
            pc,z=self.sweep();self.assertEqual((pc,z.translated),(FAIL,1),hex(addr))
            self.u.mem_write(addr,bytes([original]))
        pc,z=self.sweep();self.assertEqual((pc,z.translated,z.fallback),(POST+4,2,11))

    def test_nonmatching_static_plan_does_not_reuse_a_translated_success(self):
        self.sweep();self.sweep()
        self.u.mem_write(OWNER+64,b'nope')
        pc,z=self.sweep();self.assertEqual((pc,z.translated,z.fallback),(POST+4,1,1))

    def test_actual_geometry_predicate_matches_new_and_overlapping_ranges(self):
        p=[0x3e817020,0x20000000,0x100000,0x83080000,0x830a0000,0x830c0000,0x83100000,0x83140000,0x83180000]
        p+=list(range(0x83000000,0x83008000,0x1000))
        p += [0x90000000,0x240000,0x90c00000,0xe000,PKT,0x800000,0x93000000,0x400000,0x94000000,0x200000,0x83000000,256]
        end=0x840f3ff0;self.assertEqual(self.lib.watch_geometry(self.u._uch,self.handle),0)
        def call(n):
            self.u.mem_write(PLAN,struct.pack('<29I',*p))
            for reg,v in ((rv.UC_RISCV_REG_A0,PLAN),(rv.UC_RISCV_REG_A1,n),(rv.UC_RISCV_REG_SP,SP),(rv.UC_RISCV_REG_RA,end)):
                self.u.reg_write(reg,v)
            self.u.emu_start(0x84042c04,end,count=100000,timeout=1000000)
            self.assertEqual((self.u.reg_read(rv.UC_RISCV_REG_PC),self.u.reg_read(rv.UC_RISCV_REG_SP)),(end,SP))
            return self.u.reg_read(rv.UC_RISCV_REG_A0)
        self.assertEqual([call(14),call(14)],[1,1]);prev=p[4];p[4]=p[3]
        self.assertEqual(call(14),0);p[4]=prev
        self.assertEqual(call(15),0);p[4]=0x83200000;self.assertEqual(call(14),1)
        data=G();self.lib.geometry_stats(self.handle,C.byref(data))
        self.assertEqual((data.native,data.translated,data.refused,data.pending),(3,2,2,0))
        z=S();self.lib.scan_stats(self.handle,C.byref(z));self.assertEqual(z.bad,0)
