"""Boundary tests for the two factory host queues, independent of TX8 geometry."""
from hashlib import sha256
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests/npu/tx8/triband"))
import factory


class HostAdapter(unittest.TestCase):
    def test_both_factory_queues_require_free_owner_and_six_credits(self):
        from elftools.elf.elffile import ELFFile
        from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
        from unicorn.arm64_const import UC_ARM64_REG_PC, UC_ARM64_REG_X20, UC_ARM64_REG_X24

        path = ROOT / "research/stock/elf/stock_hostadpt.ko"
        self.assertEqual(sha256(path.read_bytes()).hexdigest(), factory.PINS["hostadpt"])
        with path.open("rb") as f:
            elf = ELFFile(f)
            self.assertEqual(factory.sym(elf, "hostadpt_tx_handler"), (0x1924, 0x5F8))
            text = factory.section(elf, ".text")

        code, state, ring = 0x100000, 0x110000, 0x120000
        for group, first, yes, no in ((0, 0x1C00, 0x1D70, 0x1C50), (1, 0x19D4, 0x1A24, 0x1AB8)):
            u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            u.mem_map(code, 0x60000)
            u.mem_write(code, text)
            u.reg_write(UC_ARM64_REG_X20, state)
            factory.put(u, state + 0x60 + group * 8, ring)
            for head in (0, 511, 512, 1018, 1019, 1023):
                factory.put(u, state + 0x38 + group * 4, head, 4)
                for free in (1, 4, 5, 6, 7, 1024):
                    tail = (head + free) % 1024
                    for busy in (0, 1):
                        factory.put(u, ring + head * 208, busy, 4)
                        u.reg_write(UC_ARM64_REG_X24, tail)
                        expected = yes if free > 5 and not busy else no
                        # Stop on the native branch before locking or calling
                        # either the skb disposer or the descriptor writer.
                        u.emu_start(code + first, code + expected, count=20)
                        self.assertEqual(u.reg_read(UC_ARM64_REG_PC), code + expected,
                                         (group, head, tail, busy))


if __name__ == "__main__":
    unittest.main()
