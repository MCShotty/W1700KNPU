"""Exercise the DWARF path exception without accepting changes to kernel object code or references."""
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'research/checkpoints/2026-12-02-current-module-link'))
from object_cache import equal_object


@unittest.skipUnless(shutil.which('clang'), 'AArch64 assembler unavailable')
class KernelCacheTests(unittest.TestCase):
    def setUp(self):
        self.t=TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.root=Path(self.t.name)

    def assemble(self, path, code=17, second='retained', wrong=False):
        file=self.root/'unit.o'
        asm=f'''.text
.globl sample
sample:
.word {code}
.section .debug_line_str,"MS",%progbits,1
.Lpath: .asciz "{path}"
.Lsecond: .asciz "{second}"
.section .debug_info,"",%progbits
.long {".Lsecond" if wrong else ".Lpath"}
.long .Lsecond
'''
        subprocess.run(['clang','--target=aarch64-linux-gnu','-x','assembler','-c','-o',file,'-'],
                       input=asm.encode(),capture_output=True,check=True)
        return file.read_bytes()

    def test_only_reviewed_path_and_its_relocation_offsets_may_change(self):
        old,new='/previous/build','/the/current/long/build'
        rewrite=lambda b:b.replace(old.encode(),new.encode())
        orig=self.assemble(old)
        moved=self.assemble(new)
        self.assertNotEqual(orig,moved)
        self.assertTrue(equal_object(orig,moved,rewrite))
        for bad in (self.assemble(new,18),self.assemble(new,second='unexpected'),self.assemble(new,wrong=True)):
            self.assertFalse(equal_object(orig,bad,rewrite))
        self.assertFalse(equal_object(orig,moved,lambda b:b))
        with self.assertRaises(ValueError):
            equal_object(orig,moved+b'overflow',rewrite)
