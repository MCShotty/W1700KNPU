"""Offline live-map checks with synthetic frames and readbacks, not replay evidence."""

import importlib.util
from pathlib import Path
import struct
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'research/checkpoints/2026-12-03-r38728-live-owner/live_map.py'
spec = importlib.util.spec_from_file_location('r38728_live_map', SOURCE)
live_map = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = live_map
spec.loader.exec_module(live_map)


class LiveMapTests(unittest.TestCase):
    def setUp(self):
        self.frames = []
        self.regions = {}
        self.allocations = []
        self.pointers = []
        self.payloads = {}
        journal = bytearray(30356)
        block = b'\xa5' * 65536
        session = b'\x3c' * 8192

        self.add_frame(1)
        for kind, count, size in ((0, 2, 4096), (1, 128, 65536),
                                  (2, 8, 4096), (5, 1, 8192)):
            for index in range(count):
                slot = len(self.allocations)
                offset = slot * 65536
                cpu = 0x180000000 + offset
                dma = 0x90000000 + offset
                alias = 0x50000000 + offset
                words = (kind, index, size, cpu & 0xffffffff, cpu >> 32, dma, 0)
                self.add_frame(2, slot, words)
                self.allocations.append((cpu, dma, size))
                self.regions[kind, index] = (alias, size)
                published = kind in (1, 5)
                struct.pack_into('<7I', journal, 276 + 28 * slot, *words)
                struct.pack_into('<I', journal, 276 + 139 * 28 + 4 * slot,
                                 15 if published else 9)
                if published:
                    self.pointers.append(alias)
                    self.payloads[alias] = session if kind == 5 else block

        for i, ptr in enumerate(self.pointers):
            is_session = i == 128
            slot = 138 if is_session else i + 2
            dma = self.allocations[slot][1]
            self.add_frame(3, i, (i + 1, int(is_session), 0 if is_session else i, dma, 0),
                           self.payloads[ptr])
        self.add_frame(4)
        self.journal = bytes(journal)

    def add_frame(self, op, arg=0, body=(), data=b''):
        serial = 22 + len(self.frames)
        words = [0] * 64
        words[5:7] = (serial, op)
        words[18] = arg
        words[19:19 + len(body)] = body
        self.frames.append((serial, op, arg, struct.pack('<64I', *words), None, data))

    def inspect(self, pointers, payloads):
        return live_map.inspect(
            live_map.expected(self.frames), self.regions, self.journal, self.journal,
            self.allocations.__getitem__, pointers, lambda ptr, size: payloads[ptr][:size],
        )

    def test_distinct_adjacent_slots_with_equal_contents_pass(self):
        first, second = self.pointers[:2]
        self.assertEqual(self.payloads[first], self.payloads[second])
        self.assertEqual(first + len(self.payloads[first]), second)

        result = self.inspect(self.pointers, self.payloads)
        self.assertEqual(result['extents'], 139)
        self.assertEqual(result['publications'], 129)
        self.assertEqual(result['published_bytes'], 128 * 65536 + 8192)
        self.assertEqual(result['content_kinds'], 2)

    def test_swapped_equal_content_pointers_are_rejected(self):
        pointers = self.pointers.copy()
        pointers[0], pointers[1] = pointers[1], pointers[0]
        with self.assertRaisesRegex(ValueError, 'Published address differs at slot 0'):
            self.inspect(pointers, self.payloads)

    def test_duplicate_equal_content_pointer_is_rejected(self):
        pointers = self.pointers.copy()
        pointers[1] = pointers[0]
        with self.assertRaisesRegex(ValueError, 'Published address differs at slot 1'):
            self.inspect(pointers, self.payloads)

    def test_equal_session_contents_at_unowned_address_are_rejected(self):
        pointers = self.pointers.copy()
        pointers[-1] += 65536
        payloads = self.payloads | {pointers[-1]: self.payloads[self.pointers[-1]]}
        with self.assertRaisesRegex(ValueError, 'Published address differs at slot 128'):
            self.inspect(pointers, payloads)

    def test_changed_bytes_at_the_correct_pointer_are_rejected(self):
        ptr = self.pointers[1]
        data = self.payloads[ptr]
        payloads = self.payloads | {ptr: bytes([data[0] ^ 1]) + data[1:]}
        with self.assertRaisesRegex(ValueError, 'Published contents differ at slot 1'):
            self.inspect(self.pointers, payloads)

    def test_incomplete_pointer_table_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Incomplete live pointer table'):
            self.inspect(self.pointers[:-1], self.payloads)

    def test_missing_final_frame_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Incomplete caller'):
            live_map.expected(self.frames[:-1])

    def test_truncated_wire_frame_is_rejected(self):
        serial, op, arg, wire, reply, data = self.frames[-1]
        self.frames[-1] = (serial, op, arg, wire[:-1], reply, data)
        with self.assertRaises(struct.error):
            live_map.expected(self.frames)

    def test_invalid_extent_geometry_is_rejected(self):
        cpu, dma, size = self.allocations[0]
        # Change only the second, unpublished extent, so publication fields stay valid.
        serial, op, arg, wire, reply, data = self.frames[2]
        for case, word, value, field in (
            ('one-byte CPU overlap', 22, (cpu & 0xffffffff) + size - 1, 'cpu'),
            ('one-byte DMA overlap', 24, dma + size - 1, 'dma'),
            ('alias-only overlap', 24, dma + 0x40000000, 'alias'),
            ('zero size', 21, 0, 'cpu'),
        ):
            with self.subTest(case=case):
                altered = bytearray(wire)
                struct.pack_into('<I', altered, 4 * word, value)
                self.frames[2] = (serial, op, arg, bytes(altered), reply, data)
                with self.assertRaisesRegex(ValueError, 'Overlapping ' + field):
                    live_map.expected(self.frames)


if __name__ == '__main__':
    unittest.main()
