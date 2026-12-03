import sys
import unittest

from linear_skb import PAGE, TxSkbs

LEN, TAIL, END, HEAD, DATA = 112, 184, 188, 192, 200


class Memory:
    def __init__(self):
        self.blocks = {}
        self.objects = 0
        self.pages = []
        self.writes = 0
        self.reuse_obj = self.reuse_dma = False

    def alloc_obj(self, size):
        base = 0x100000000
        if self.reuse_obj:
            return base
        address = base + self.objects * PAGE
        self.objects += 1
        self.blocks[address] = bytearray(size)
        return address

    def alloc_page(self):
        index = len(self.pages)
        cpu = 0x200000000 + index * PAGE
        dma = 0x300000000 + (0 if self.reuse_dma else index) * PAGE
        self.pages.append((cpu, dma))
        self.blocks[cpu] = bytearray(PAGE)
        return cpu, dma

    def window(self, address, width):
        for base, block in self.blocks.items():
            offset = address - base
            if 0 <= offset <= len(block) - width:
                return block, slice(offset, offset + width)
        raise AssertionError(('out-of-range access', address, width))

    def read(self, address, width):
        block, span = self.window(address, width)
        return int.from_bytes(block[span], sys.byteorder)

    def write(self, address, value, width):
        block, span = self.window(address, width)
        block[span] = value.to_bytes(width, sys.byteorder)
        self.writes += 1


class TxSkbsTest(unittest.TestCase):
    def setUp(self):
        self.mem = Memory()
        self.tx = TxSkbs(self.mem.alloc_obj, self.mem.alloc_page,
                         self.mem.read, self.mem.write)

    def rejected(self, operation, *args):
        before = self.mem.writes
        with self.assertRaises(ValueError):
            operation(*args)
        self.assertEqual(self.mem.writes, before)

    def new(self, total):
        skb = self.tx.allocate(total)
        cpu, dma = self.mem.pages[-1]
        fields = ((LEN, 4), (TAIL, 4), (END, 4), (HEAD, 8), (DATA, 8))
        self.assertEqual([self.mem.read(skb + off, w) for off, w in fields],
                         [0, 0, 256, cpu, cpu])
        self.assertEqual(self.tx.by_data(cpu), skb)
        return skb, cpu, dma

    def reserve(self, skb, cpu):
        self.mem.write(skb + TAIL, 64, 4)
        self.mem.write(skb + DATA, cpu + 64, 8)
        self.assertIsNone(self.tx.by_data(cpu))
        self.assertEqual(self.tx.by_data(cpu + 64), skb)
        self.assertIsNone(self.tx.by_data(cpu + 65))

    def append(self, skb, cpu, payload):
        ptr = self.tx.put_tail(skb, payload)
        self.assertEqual(ptr, cpu + 64)
        self.assertEqual(self.mem.read(skb + LEN, 4), payload)
        self.assertEqual(self.mem.read(skb + TAIL, 4), 64 + payload)
        self.assertEqual(self.mem.read(skb + DATA, 8), cpu + 64)
        self.mem.write(ptr, payload, 1)

    def push(self, skb, cpu, total):
        self.assertEqual(self.tx.push_header(skb, 64), cpu)
        self.assertEqual(self.mem.read(skb + LEN, 4), total)
        self.assertEqual(self.mem.read(skb + TAIL, 4), total)
        self.assertEqual(self.mem.read(skb + DATA, 8), cpu)
        self.assertEqual(self.tx.by_data(cpu), skb)
        self.assertIsNone(self.tx.by_data(cpu + 64))

    def test_two_live_commands(self):
        self.assertEqual(PAGE, 4096)
        a, acpu, adma = self.new(68)
        b, bcpu, bdma = self.new(76)
        self.assertNotEqual(a, b)
        self.assertNotEqual(acpu, bcpu)
        self.assertNotEqual(adma, bdma)
        self.reserve(a, acpu)
        self.reserve(b, bcpu)
        self.append(a, acpu, 4)
        self.assertEqual(self.mem.read(b + LEN, 4), 0)
        self.assertEqual(self.mem.read(b + TAIL, 4), 64)
        self.append(b, bcpu, 12)
        self.push(a, acpu, 68)
        self.assertEqual(self.tx.by_data(bcpu + 64), b)
        self.assertEqual(self.tx.mapping(a), (acpu, adma, 68))
        self.push(b, bcpu, 76)
        self.assertEqual(self.tx.mapping(b), (bcpu, bdma, 76))
        self.assertEqual(self.mem.read(acpu + 64, 1), 4)
        self.assertEqual(self.mem.read(bcpu + 64, 1), 12)
        self.assertEqual(self.tx.by_data(acpu), a)
        self.rejected(self.tx.mapping, a)
        self.rejected(self.tx.mapping, b)

    def test_bounds_and_mapping_validation(self):
        for size in (0, 64, 69, 77):
            self.rejected(self.tx.allocate, size)
        skb, cpu, dma = self.new(68)
        self.rejected(self.tx.put_tail, skb, 4)
        self.rejected(self.tx.push_header, skb, 64)
        self.rejected(self.tx.mapping, skb)
        self.reserve(skb, cpu)
        for length in (-1, 5, 193):
            self.rejected(self.tx.put_tail, skb, length)
        self.append(skb, cpu, 4)
        self.rejected(self.tx.mapping, skb)
        self.rejected(self.tx.push_header, skb, 63)
        self.push(skb, cpu, 68)
        self.rejected(self.tx.push_header, skb, 64)

        for off, width, bad in ((LEN, 4, 67), (TAIL, 4, 69), (END, 4, 255),
                                (HEAD, 8, cpu + 1), (DATA, 8, cpu + 1)):
            old = self.mem.read(skb + off, width)
            self.mem.write(skb + off, bad, width)
            self.rejected(self.tx.mapping, skb)
            self.mem.write(skb + off, old, width)
        self.assertEqual(self.tx.mapping(skb), (cpu, dma, 68))

    def test_allocator_cannot_reuse_outstanding_addresses(self):
        a, cpu, dma = self.new(68)
        self.reserve(a, cpu)
        self.append(a, cpu, 4)
        self.push(a, cpu, 68)
        self.assertEqual(self.tx.mapping(a), (cpu, dma, 68))
        self.mem.reuse_dma = True
        self.rejected(self.tx.allocate, 76)
        self.mem.reuse_dma = False
        self.mem.reuse_obj = True
        self.rejected(self.tx.allocate, 76)
        self.mem.reuse_obj = False
        b, bcpu, bdma = self.new(76)
        self.reserve(b, bcpu)
        self.append(b, bcpu, 12)
        self.push(b, bcpu, 76)
        self.assertEqual(self.tx.mapping(b), (bcpu, bdma, 76))
        self.assertEqual(self.tx.by_data(cpu), a)
        self.rejected(self.tx.mapping, a)


if __name__ == '__main__':
    unittest.main()
