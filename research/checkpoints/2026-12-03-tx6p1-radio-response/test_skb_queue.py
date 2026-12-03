import struct
import unittest

from skb_queue import GuestSkbQueue


BASE = 0x100000000
HEAD = BASE + 0x30
NODES = tuple(BASE + 0x80 + 24 * i for i in range(5))


class Memory:
    def __init__(self):
        self.data = bytearray((11 + 75 * i) & 255 for i in range(0x200))
        self.writes = []

    def offset(self, address, width):
        start = address - BASE
        if width <= 0 or not 0 <= start <= len(self.data) - width:
            raise IndexError('unmapped guest memory')
        return start

    def read(self, address, width):
        start = self.offset(address, width)
        return int.from_bytes(self.data[start:start + width], 'little')

    def write(self, address, value, width):
        self.writes.append((address, value, width))
        start = self.offset(address, width)
        self.data[start:start + width] = value.to_bytes(width, 'little')


class GuestSkbQueueTests(unittest.TestCase):
    def setUp(self):
        self.mem = Memory()
        for ptr in NODES:
            self.put(ptr, 'QQ', 0, 0)
        self.put(HEAD, 'QQI', HEAD, HEAD, 0)
        self.empty = bytes(self.mem.data)
        self.q = GuestSkbQueue(self.mem.read, self.mem.write, HEAD)
        self.assertEqual(self.mem.data, self.empty)
        self.assertFalse(self.mem.writes)

    def put(self, address, fmt, *values):
        struct.pack_into('<' + fmt, self.mem.data, address - BASE, *values)

    def image(self, nodes):
        data = bytearray(self.empty)
        path = (HEAD, *nodes, HEAD)
        struct.pack_into('<QQI', data, HEAD - BASE, path[1], path[-2], len(nodes))
        for prev, ptr, nxt in zip(path, path[1:], path[2:]):
            struct.pack_into('<QQ', data, ptr - BASE, nxt, prev)
        return data

    def check(self, *nodes):
        writes = len(self.mem.writes)
        self.assertEqual(self.q.validate(), nodes)
        self.assertEqual(len(self.mem.writes), writes)
        self.assertEqual(self.mem.data, self.image(nodes))

    def denied(self, operation, *args):
        before = bytes(self.mem.data)
        writes = len(self.mem.writes)
        with self.assertRaises(ValueError):
            operation(*args)
        self.assertEqual(len(self.mem.writes), writes)
        self.assertEqual(self.mem.data, before)

    def check_invalid_queue(self):
        self.denied(self.q.validate)
        self.denied(self.q.pop)
        self.denied(self.q.append, NODES[-1])

    def test_fifo_and_canaries(self):
        a, b, c = NODES[:3]
        self.check()
        self.assertEqual(self.q.pop(), 0)
        self.assertFalse(self.mem.writes)
        self.q.append(a)
        self.check(a)
        self.q.append(b)
        self.check(a, b)
        self.assertEqual(self.q.pop(), a)
        self.check(b)
        self.q.append(c)
        self.check(b, c)
        self.q.append(a)
        self.check(b, c, a)
        for ptr, left in ((b, (c, a)), (c, (a,)), (a, ())):
            self.assertEqual(self.q.pop(), ptr)
            self.check(*left)
        writes = len(self.mem.writes)
        self.assertEqual(self.q.pop(), 0)
        self.assertEqual(len(self.mem.writes), writes)

    def test_preinitialized_live_queue(self):
        a, b, c = NODES[:3]
        self.mem.data[:] = self.image((b, a))
        self.q = GuestSkbQueue(self.mem.read, self.mem.write, HEAD)
        self.check(b, a)
        self.assertFalse(self.mem.writes)
        self.mem.data[:] = self.image((c, b, a))
        self.assertEqual(self.q.pop(), c)
        self.check(b, a)

    def test_duplicate_and_capacity(self):
        self.q.append(NODES[0])
        self.denied(self.q.append, NODES[0])
        for ptr in NODES[1:4]:
            self.q.append(ptr)
        self.check(*NODES[:4])
        self.denied(self.q.append, NODES[4])
        self.assertEqual(self.q.pop(), NODES[0])
        self.q.append(NODES[4])
        self.check(*NODES[1:])

    def test_bad_append_candidates(self):
        a, b = NODES[:2]
        self.q.append(a)
        unaligned = BASE + 0x181
        for ptr in (unaligned, HEAD - 16, a + 16):
            self.put(ptr, 'QQ', 0, 0)
        for ptr in (0, -8, HEAD, unaligned, HEAD - 16, a + 16, BASE + len(self.mem.data)):
            with self.subTest(ptr=ptr):
                self.denied(self.q.append, ptr)
        for links in ((HEAD, 0), (0, HEAD)):
            with self.subTest(links=links):
                self.put(b, 'QQ', *links)
                self.denied(self.q.append, b)

    def test_corrupt_qlen_and_links(self):
        a, b, c = NODES[:3]
        good = self.image((a, b, c))
        for address, fmt, value in (
            (HEAD + 16, 'I', 0), (HEAD + 16, 'I', 2), (HEAD + 16, 'I', 4),
            (HEAD, 'Q', HEAD), (HEAD + 8, 'Q', a),
            (b + 8, 'Q', HEAD), (b, 'Q', a), (b, 'Q', 0),
            (b, 'Q', BASE + len(self.mem.data)),
        ):
            with self.subTest(address=address, value=value):
                self.mem.data[:] = good
                self.put(address, fmt, value)
                self.check_invalid_queue()

    def test_consistent_but_out_of_bounds_queues(self):
        a = NODES[0]
        for nodes in (NODES, (HEAD - 16,), (a, a + 16)):
            with self.subTest(nodes=nodes):
                self.mem.data[:] = self.image(nodes)
                self.check_invalid_queue()


if __name__ == '__main__':
    unittest.main()
