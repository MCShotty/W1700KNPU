"""Exercise the hook and MMIO CSR observers on the same harmless RV32 load/store."""
import ctypes as C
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
PAGES=(0x1ec03000,0x1ec0c000,0x0c200000,0x1fc08000,0x1fc48000)


class Sample(C.Structure):
    _fields_=[('count',C.c_uint64),('first',C.c_uint32),('last',C.c_uint32)]

class Site(C.Structure):
    _fields_=[('hits',C.c_uint64),('pc',C.c_uint32),('hook',C.c_size_t)]


class Watch(C.Structure):
    _fields_=[('hooks',C.c_size_t*2),('values',(Sample*2)*4),('digest',C.c_uint64),('bad',C.c_uint32),('width',C.c_uint32)]


class Port(C.Structure):
    _fields_=[('addr',C.c_uint32),('mode',C.c_uint32),('rw',Sample*2)]


class Page(C.Structure):
    _fields_=[('owner',C.c_void_p),('base',C.c_uint32),('active',C.c_uint32),('words',C.c_uint32*1024)]


class Dev(C.Structure):
    _fields_=[('ports',Port*32),('pages',Page*5),('count',C.c_uint32),('bad',C.c_uint32),('width',C.c_uint32),('digest',C.c_uint64)]


@unittest.skipUnless(uc and shutil.which('cc'),'requires Unicorn and a C compiler')
class DeviceRegistersTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        lib=Path(uc.__file__).resolve().parent
        if not (lib/'include/unicorn/unicorn.h').is_file() or not (lib/'lib/libunicorn.so.2').is_file():
            raise unittest.SkipTest('requires matching Unicorn development bundle')
        tmp=tempfile.TemporaryDirectory();cls.addClassCleanup(tmp.cleanup);so=Path(tmp.name)/'regs.so'
        subprocess.run(['cc','-std=c11','-O2','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(lib/'include'),
                        ROOT/'research/checkpoints/2026-12-04-npu-hw-start/fast_regs.c',
                        '-L'+str(lib/'lib'),'-l:libunicorn.so.2','-o',so],check=True)
        cls.dll=C.CDLL(str(so))
        for name,kind in [('map_devices',Dev),('unmap_devices',Dev),('start_register_watch',Watch),('end_register_watch',Watch)]:
            fn=getattr(cls.dll,name);fn.argtypes=[C.c_void_p,C.POINTER(kind)];fn.restype=C.c_int
        for fn in (cls.dll.watch_entry,cls.dll.unwatch_entry):
            fn.argtypes=[C.c_void_p,C.POINTER(Site)];fn.restype=C.c_int

    def test_native_entry_counter_cannot_complete_a_guest_computation(self):
        vm=uc.Uc(uc.UC_ARCH_RISCV,uc.UC_MODE_RISCV32);vm.mem_map(0x1000,4096,5)
        vm.mem_write(0x1000,struct.pack('<II',0x00150513,0x00250513))
        s=Site(0,0x1004,0);self.assertEqual(self.dll.watch_entry(vm._uch,C.byref(s)),0)
        self.assertNotEqual(self.dll.watch_entry(vm._uch,C.byref(s)),0)
        for i in range(4):
            vm.emu_start(0x1000,0x1008,count=2)
            self.assertEqual((s.hits,vm.reg_read(rv.UC_RISCV_REG_A0)),(i+1,3*(i+1)))
        self.assertEqual(self.dll.unwatch_entry(vm._uch,C.byref(s)),0)
        vm.emu_start(0x1000,0x1008,count=2);self.assertEqual((s.hits,vm.reg_read(rv.UC_RISCV_REG_A0)),(4,15))

    def sample(self,mmio,mode=3,pc=0x1008,address=0x1fc08030):
        vm=uc.Uc(uc.UC_ARCH_RISCV,uc.UC_MODE_RISCV32);vm.mem_map(0x1000,4096,5)
        for p in PAGES:vm.mem_map(p,4096,3)
        vm.mem_write(0x1000,struct.pack('<II',0x00052603,0x00b52023))
        addr=0x1fc08030;vm.mem_write(addr,struct.pack('<I',17));vm.mem_write(addr+8,b'keep')
        vm.reg_write(rv.UC_RISCV_REG_A0,address);vm.reg_write(rv.UC_RISCV_REG_A1,21)
        if mmio:
            d=Dev();d.count=1;d.ports[0].addr=addr;d.ports[0].mode=mode
            start,end=self.dll.map_devices,self.dll.unmap_devices;values=d.ports[0].rw
        else:
            d=Watch();start,end=self.dll.start_register_watch,self.dll.end_register_watch;values=d.values[0]
        self.assertEqual(start(vm._uch,C.byref(d)),0)
        try:vm.emu_start(0x1000,pc,count=2)
        finally:self.assertEqual(end(vm._uch,C.byref(d)),0)
        self.assertEqual(vm.mem_read(addr+8,4),b'keep')
        return d.bad,d.digest,list((v.count,v.first,v.last) for v in values),struct.unpack('<I',vm.mem_read(addr,4))[0]

    def test_hook_and_mmio_match_reads_writes_and_digest(self):
        x=self.sample(False);self.assertEqual(self.sample(True),x)
        self.assertEqual((x[0],x[2],x[3]),(0,[(1,17,17),(1,21,21)],21))

    def test_wrong_direction_or_register_never_writes(self):
        x=self.sample(True,mode=1);self.assertEqual((x[0],x[3]),(0x1fc08030,17))
        x=self.sample(True,address=0x1fc08038,pc=0x1004);self.assertEqual((x[0],x[3]),(0x1fc08038,17))
