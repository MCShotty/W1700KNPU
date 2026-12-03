import unittest

from start_control import StartControl


SKB, CPU, DMA = 0x2000, 0x4000, 0x8000
LIMIT = 1 << 64
FIELDS = ((112, 4), (184, 4), (188, 4), (192, 8), (200, 8))


class Memory:
    def __init__(self, skb=SKB, cpu=CPU, dma=DMA):
        self.skb, self.cpu, self.dma = skb, cpu, dma
        self.allowed = (
            {(skb + offset, width) for offset, width in FIELDS}
            if type(skb) is int else set()
        )
        self.cells, self.overrides = {}, {}
        self.allocations, self.reads, self.writes = [], [], []
        self.control = StartControl(self.alloc_obj, self.alloc_page, self.read, self.write)

    def alloc_obj(self, size):
        self.allocations.append(('object', size))
        return self.skb

    def alloc_page(self):
        self.allocations.append(('page',))
        return self.cpu, self.dma

    def read(self, address, width):
        if type(address) is not int or (address, width) not in self.allowed:
            raise AssertionError('read outside the metadata layout')
        self.reads.append((address, width))
        if address in self.overrides:
            return self.overrides[address]
        return int.from_bytes(bytes(self.cells[address + i] for i in range(width)), 'little')

    def write(self, address, value, width):
        if type(address) is not int or (address, width) not in self.allowed:
            raise AssertionError('write outside the metadata layout')
        self.writes.append((address, value, width))
        for i, byte in enumerate(value.to_bytes(width, 'little')):
            self.cells[address + i] = byte

    def reserve(self):
        self.write(self.skb + 184, 64, 4)
        self.write(self.skb + 200, self.cpu + 64, 8)


class StartControlTests(unittest.TestCase):
    def rejected(self, mem, method, *args):
        cells, writes = mem.cells.copy(), mem.writes[:]
        with self.assertRaises(ValueError):
            method(*args)
        self.assertEqual(mem.cells, cells)
        self.assertEqual(mem.writes, writes)

    def check_step(self, mem, method, args, result, writes):
        mem.reads.clear()
        mem.writes.clear()
        self.assertEqual(method(*args), result)
        self.assertEqual(set(mem.reads), mem.allowed)
        self.assertCountEqual(mem.writes, writes)

    def test_happy_path_and_one_shots(self):
        mem = Memory()
        sc = mem.control
        self.assertEqual(sc.allocate(72), SKB)
        self.assertCountEqual(mem.allocations, [('object', 256), ('page',)])
        self.assertCountEqual(mem.writes, [
            (SKB + offset, value, width)
            for (offset, width), value in zip(FIELDS, (0, 0, 256, CPU, CPU))
        ])
        self.rejected(mem, sc.allocate, 72)
        self.assertCountEqual(mem.allocations, [('object', 256), ('page',)])
        self.rejected(mem, sc.put, SKB, 8)
        self.rejected(mem, sc.push, SKB, 64)
        self.rejected(mem, sc.mapping, SKB)
        mem.reserve()
        self.rejected(mem, sc.mapping, SKB)
        self.check_step(mem, sc.put, (SKB, 8), CPU + 64,
                        [(SKB + 112, 8, 4), (SKB + 184, 72, 4)])
        self.rejected(mem, sc.put, SKB, 8)
        self.rejected(mem, sc.mapping, SKB)
        self.check_step(mem, sc.push, (SKB, 64), CPU,
                        [(SKB + 112, 72, 4), (SKB + 200, CPU, 8)])
        self.rejected(mem, sc.push, SKB, 64)
        self.check_step(mem, sc.mapping, (SKB,), (CPU, DMA, 72), [])
        self.rejected(mem, sc.mapping, SKB)

    def test_arguments_must_be_exact_integers_and_ids_must_match(self):
        skb = 1  # True compares equal to this valid ID but must be rejected.
        mem = Memory(skb=skb)
        sc = mem.control
        for requested in (True, 72.0, '72', 0, 71, 73):
            self.rejected(mem, sc.allocate, requested)
        self.assertEqual(mem.allocations, [])
        for method, args in ((sc.put, (skb, 8)), (sc.push, (skb, 64)), (sc.mapping, (skb,))):
            self.rejected(mem, method, *args)
        sc.allocate(72)
        mem.reserve()
        for method, args in ((sc.put, (8,)), (sc.push, (64,)), (sc.mapping, ())):
            for wrong_skb in (True, float(skb), str(skb), 0, skb + 1):
                self.rejected(mem, method, wrong_skb, *args)
            if args:
                size = args[0]
                for wrong_size in (True, float(size), str(size), size - 1, size + 1):
                    self.rejected(mem, method, skb, wrong_size)
            method(skb, *args)

    def test_each_field_is_validated_before_any_write(self):
        mem = Memory()
        sc = mem.control
        sc.allocate(72)
        mem.reserve()
        for method, args in ((sc.put, (SKB, 8)), (sc.push, (SKB, 64)), (sc.mapping, (SKB,))):
            for offset, width in FIELDS:
                with self.subTest(method=method.__name__, offset=offset):
                    address = SKB + offset
                    old = mem.read(address, width)
                    mem.write(address, old ^ 1, width)
                    self.rejected(mem, method, *args)
                    mem.write(address, old, width)
            value = mem.read(SKB + 112, 4)
            mem.overrides[SKB + 112] = False if value == 0 else float(value)
            self.rejected(mem, method, *args)
            del mem.overrides[SKB + 112]
            method(*args)

    def test_bad_spans_and_overlap_are_rejected_before_writes(self):
        for skb, cpu, dma in (
            (True, CPU, DMA), (0, CPU, DMA), (-1, CPU, DMA), (float(SKB), CPU, DMA),
            (LIMIT - 255, CPU, DMA), (SKB, 0, DMA), (SKB, CPU, 0),
            (SKB, CPU + 1, DMA), (SKB, CPU, DMA + 1), (SKB, LIMIT, DMA), (SKB, CPU, LIMIT),
            (SKB, float(CPU), DMA), (SKB, CPU, float(DMA)),
            (CPU - 255, CPU, DMA), (CPU + 4095, CPU, DMA),
        ):
            with self.subTest(skb=skb, cpu=cpu, dma=dma):
                mem = Memory(skb, cpu, dma)
                self.rejected(mem, mem.control.allocate, 72)

    def test_touching_spans_and_last_u64_byte_are_valid(self):
        for skb, cpu, dma in (
            (CPU - 256, CPU, DMA), (CPU + 4096, CPU, DMA),
            (SKB, LIMIT - 4096, LIMIT - 4096),
            (LIMIT - 256, CPU, LIMIT - 4096), (SKB, CPU, SKB),
        ):
            with self.subTest(skb=skb, cpu=cpu, dma=dma):
                mem = Memory(skb, cpu, dma)
                sc = mem.control
                self.assertEqual(sc.allocate(72), skb)
                mem.reserve()
                self.assertEqual(sc.put(skb, 8), cpu + 64)
                self.assertEqual(sc.push(skb, 64), cpu)
                self.assertEqual(sc.mapping(skb), (cpu, dma, 72))


if __name__ == '__main__':
    unittest.main()
