import unittest

from scatter_skb import ScatterSkbs

PAGE = 4096
OBJ, CPU, DMA = (i << 32 for i in (1, 2, 3))
FIELDS = ((112, 4), (184, 4), (188, 4), (192, 8), (200, 8))


class Memory:
    def __init__(self, objects=(OBJ,), spans=((CPU, DMA),)):
        self.objects = iter(objects)
        self.spans = iter(spans)
        self.regions = []
        self.bytes = {}
        self.writes = []

    def alloc_obj(self, size):
        if size != 256:
            raise AssertionError('unexpected skb size')
        addr = next(self.objects)
        self.regions.append((addr, addr + size))
        return addr

    def alloc_span(self, size):
        cpu, dma = next(self.spans)
        pages = (size + PAGE - 1) // PAGE
        self.regions.append((cpu, cpu + pages * PAGE))
        return cpu, dma

    def check(self, addr, size):
        if not any(lo <= addr and addr + size <= hi for lo, hi in self.regions):
            raise AssertionError(f'out-of-bounds memory access: {addr:#x}, {size}')

    def get(self, addr, size):
        self.check(addr, size)
        return bytes(self.bytes.get(addr + i, 0) for i in range(size))

    def store(self, addr, data):
        self.check(addr, len(data))
        self.bytes.update((addr + i, byte) for i, byte in enumerate(data))

    def read(self, addr, width):
        return int.from_bytes(self.get(addr, width), 'little')

    def write(self, addr, value, width):
        self.writes.append((addr, value, width))
        self.store(addr, value.to_bytes(width, 'little'))

    def open(self):
        return ScatterSkbs(self.alloc_obj, self.alloc_span, self.read, self.write)


def fields(mem, skb):
    return tuple(mem.read(skb + off, width) for off, width in FIELDS)


def reserve(mem, skb):
    mem.write(skb + 184, 64, 4)
    mem.write(skb + 200, mem.read(skb + 192, 8) + 64, 8)


class ScatterTests(unittest.TestCase):
    def rejected(self, mem, call, *args):
        before, writes = mem.bytes.copy(), mem.writes[:]
        with self.assertRaises(ValueError):
            call(*args)
        self.assertEqual(mem.writes, writes)
        self.assertEqual(mem.bytes, before)

    def test_replay(self):
        for length in (4096, 192):
            with self.subTest(length=length):
                mem = Memory()
                skbs = mem.open()
                skb = skbs.allocate(length)
                end = length + 64
                self.assertEqual(skb, OBJ)
                self.assertEqual(fields(mem, skb), (0, 0, end, CPU, CPU))
                headroom = bytes([0xa5]) * 64
                mem.store(CPU, headroom)
                reserve(mem, skb)
                data = skbs.put(skb, length)
                self.assertEqual(data, CPU + 64)
                self.assertEqual(fields(mem, skb), (length, end, end, CPU, data))
                payload = bytes((i * 7 + 3) % 256 for i in range(length))
                mem.store(data, payload)
                self.assertEqual(
                    skbs.map(skb, CPU, 64, length, 1), (data, DMA + 64, length)
                )
                self.assertEqual(mem.get(CPU, 64), headroom)
                self.assertEqual(mem.get(data, length), payload)
                if length == PAGE:
                    self.assertEqual(mem.get(CPU + PAGE, 64), payload[-64:])
                self.assertEqual(skbs.locate(data), skb)
                for other in (CPU, data - 1, data + 1, data + length):
                    self.assertIsNone(skbs.locate(other))

    def test_invalid_put_and_map_do_not_write(self):
        mem = Memory()
        skbs = mem.open()
        skb = skbs.allocate(192)
        self.rejected(mem, skbs.put, skb, 192)
        mem.write(skb + 184, 64, 4)
        self.rejected(mem, skbs.put, skb, 192)
        reserve(mem, skb)
        self.rejected(mem, skbs.put, skb, 191)
        args = (skb, CPU, 64, 192, 1)
        self.rejected(mem, skbs.map, *args)
        self.assertEqual(skbs.put(skb, 192), CPU + 64)
        self.rejected(mem, skbs.put, skb, 192)
        for bad in ((CPU, 64, 192, 0), (CPU, 63, 192, 1),
                    (CPU + PAGE, 64, 192, 1), (CPU, 64, 191, 1)):
            with self.subTest(map_args=bad):
                self.rejected(mem, skbs.map, skb, *bad)
        for off, width in FIELDS:
            with self.subTest(field=off):
                addr = skb + off
                original = mem.read(addr, width)
                mem.write(addr, original ^ 1, width)
                self.rejected(mem, skbs.map, *args)
                mem.write(addr, original, width)
        self.assertEqual(skbs.map(*args), (CPU + 64, DMA + 64, 192))
        self.rejected(mem, skbs.map, *args)
        self.assertEqual(skbs.locate(CPU + 64), skb)

    def test_rounding_and_length_bounds(self):
        mem = Memory()
        skbs = mem.open()
        for size in (-1, 0, PAGE + 1):
            self.rejected(mem, skbs.allocate, size)
        self.assertEqual(fields(mem, skbs.allocate(1)), (0, 0, 128, CPU, CPU))

    def test_overlapping_or_unaligned_allocations(self):
        next_cpu, next_dma, next_obj = CPU + 2 * PAGE, DMA + 2 * PAGE, OBJ + PAGE
        for obj, cpu, dma in (
            (next_obj, CPU + PAGE, next_dma),
            (next_obj, next_cpu, DMA + PAGE),
            (CPU + PAGE + 512, next_cpu, next_dma),
            (OBJ + 128, next_cpu, next_dma),
            (next_obj, OBJ, next_dma),
            (next_cpu + 128, next_cpu, next_dma),
            (next_obj, next_cpu + 1, next_dma),
            (next_obj, next_cpu, next_dma + 1),
        ):
            with self.subTest(obj=obj, cpu=cpu, dma=dma):
                mem = Memory((OBJ, obj), ((CPU, DMA), (cpu, dma)))
                skbs = mem.open()
                first = skbs.allocate(PAGE)
                reserve(mem, first)
                data = skbs.put(first, PAGE)
                self.rejected(mem, skbs.allocate, 192)
                self.assertEqual(skbs.locate(data), first)
                self.assertEqual(
                    skbs.map(first, CPU, 64, PAGE, 1), (data, DMA + 64, PAGE)
                )

    def test_adjacent_allocations(self):
        spans = ((CPU, DMA), (CPU + 2 * PAGE, DMA + 2 * PAGE))
        mem = Memory((OBJ, OBJ + 256), spans)
        skbs = mem.open()
        lengths = (PAGE, 192)
        skbs_by_span = [skbs.allocate(length) for length in lengths]
        for skb, (cpu, dma), length in zip(skbs_by_span, spans, lengths):
            reserve(mem, skb)
            data = skbs.put(skb, length)
            self.assertEqual(skbs.locate(data), skb)
            self.assertEqual(skbs.map(skb, cpu, 64, length, 1),
                             (cpu + 64, dma + 64, length))


if __name__ == '__main__':
    unittest.main()
