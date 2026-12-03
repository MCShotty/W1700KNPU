"""Exercise the cold replay's coherent mapper without booting either emulator."""
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / part) for part in (
    '.local/npu-reset/python-lib',
    'research/checkpoints/2026-12-03-tx5-cold-inflight',
    'research/checkpoints/2026-12-03-tx4-rro-close',
)]
import native_mailbox
from unicorn import Uc, UC_ARCH_RISCV, UC_MODE_RISCV32


class CoherentMapper(unittest.TestCase):
    base = 0x43000000
    dma = 0x83000000
    page = 4096

    def setUp(self):
        self.cpu = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
        self.guest = SimpleNamespace(cpu=self.cpu, request_alias=self.base, bound_pages=set())

    def test_fresh_extent_and_duplicate_alias(self):
        n = 65536
        with patch.object(self.cpu, 'mem_map', wraps=self.cpu.mem_map) as mapped:
            self.assertEqual(native_mailbox.map_span(self.guest, self.dma, n), self.base)
            with self.assertRaisesRegex(ValueError, 'Repeated modeled allocation'):
                native_mailbox.map_span(self.guest, self.base, n)
        mapped.assert_called_once_with(self.base, n)
        self.assertEqual(self.guest.bound_pages, set(range(self.base, self.base + n, self.page)))
        self.assertEqual(bytes(self.cpu.mem_read(self.base, n)), bytes(n))

    def test_mailbox_prefix_reuses_only_existing_pages(self):
        self.cpu.mem_map(self.base, 2 * self.page)
        with patch.object(self.cpu, 'mem_map', wraps=self.cpu.mem_map) as mapped:
            native_mailbox.map_span(self.guest, self.dma, 2 * self.page + 1, prefix=True)
        mapped.assert_called_once_with(self.base + 2 * self.page, self.page)
        self.assertEqual(len(self.guest.bound_pages), 3)

    def test_rejects_late_overlap_before_changing_guest(self):
        for offset, allow_prefix in ((self.page, False), (2 * self.page, True)):
            with self.subTest(offset=offset, allow_prefix=allow_prefix):
                self.cpu.mem_map(self.base + offset, self.page)
                try:
                    with patch.object(self.cpu, 'mem_map', wraps=self.cpu.mem_map) as mapped:
                        with self.assertRaisesRegex(ValueError, 'Unrelated live mapping'):
                            native_mailbox.map_span(self.guest, self.dma, 3 * self.page, prefix=allow_prefix)
                        mapped.assert_not_called()
                    self.assertFalse(self.guest.bound_pages)
                finally:
                    self.cpu.mem_unmap(self.base + offset, self.page)

    def test_partial_region_is_not_a_mailbox_page(self):
        # Unicorn uses whole pages. Inject an incomplete reported interval to
        # exercise the fail-closed branch, without granting a real mapping.
        with patch.object(self.cpu, 'mem_regions', return_value=[(self.base, self.base + 50, 7)]), \
             patch.object(self.cpu, 'mem_map', wraps=self.cpu.mem_map) as mapped:
            with self.assertRaisesRegex(ValueError, 'Unrelated live mapping'):
                native_mailbox.map_span(self.guest, self.dma, 1, prefix=True)
            mapped.assert_not_called()
        self.assertFalse(self.guest.bound_pages)

    def test_rejects_stale_mailbox_contents(self):
        self.cpu.mem_map(self.base, self.page)
        self.cpu.mem_write(self.base + 31, b'\x01')
        with self.assertRaisesRegex(ValueError, 'Nonempty newly mapped coherent allocation'):
            native_mailbox.map_span(self.guest, self.dma, 32, prefix=True)
        self.assertEqual(bytes(self.cpu.mem_read(self.base + 31, 1)), b'\x01')

    def test_out_of_window_unaligned_and_empty_extents(self):
        for address, n in ((self.dma - self.page, 1), (self.dma + 1, 1),
                           (self.dma, 0), (self.dma + (16 << 20) - self.page, self.page + 1)):
            with self.subTest(address=address, n=n):
                with self.assertRaisesRegex(ValueError, 'Invalid coherent extent'):
                    native_mailbox.map_span(self.guest, address, n)
        self.assertFalse(self.guest.bound_pages)
        self.assertEqual(list(self.cpu.mem_regions()), [])


if __name__ == '__main__':
    unittest.main()
