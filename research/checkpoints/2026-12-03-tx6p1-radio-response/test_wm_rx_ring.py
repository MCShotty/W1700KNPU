import struct
import unittest

from wm_rx_ring import complete_event


class Fixture:
    def __init__(self):
        self.q = dict(q=0x1_0000_1000, n=512, buf=2368, desc=0x1_0001_0000,
                      dma=0x80000000, entry=0x1_0002_0000, bar=0x240)
        self.cpu_page, self.dma_page = 0x305000, 0x80200000
        self.cpu_desc = self.q['desc'] + 511 * 16
        self.dma_desc = self.q['dma'] + 511 * 16
        self.entry = self.q['entry'] + 511 * 40
        self.host = {
            self.q['q']: bytearray(128),
            self.q['desc']: bytearray(512 * 16),
            self.q['entry']: bytearray(512 * 40),
            self.cpu_page: bytearray([0xa5]) * self.q['buf'],
        }
        self.device = {self.q['dma']: self.host[self.q['desc']],
                       self.dma_page: self.host[self.cpu_page]}
        self.regs = {self.q['bar'] + 8: 0, self.q['bar'] + 12: 511}
        self.log = []
        for off, width, value in (
            (16, 8, self.q['entry']), (32, 8, self.q['desc']), (42, 2, 0), (44, 2, 511),
            (48, 4, 512), (52, 4, 1), (56, 4, self.q['buf']), (62, 2, 0), (104, 8, self.q['dma']),
        ):
            self.put(self.q['q'] + off, width, value)
        self.put(self.entry, 8, self.cpu_page)
        self.put(self.entry + 16, 8, self.dma_page)
        self.put(self.entry + 32, 2, 2048)
        self.put(self.cpu_desc, 4, self.dma_page)
        self.put(self.cpu_desc + 4, 4, 2048 << 16)

    @staticmethod
    def span(mapping, addr, size):
        for base, backing in mapping.items():
            off = addr - base
            if 0 <= off <= len(backing) - size:
                return backing, slice(off, off + size)
        raise AssertionError(f'unmapped {addr:#x}+{size}')

    def put(self, addr, width, value):
        backing, part = self.span(self.host, addr, width)
        backing[part] = value.to_bytes(width, 'little')

    def read(self, addr, width):
        backing, part = self.span(self.host, addr, width)
        return int.from_bytes(backing[part], 'little')

    def host_bytes(self, addr, size):
        self.log.append(('host', addr, size))
        backing, part = self.span(self.host, addr, size)
        return bytes(backing[part])

    def device_write(self, addr, data):
        self.log.append(('dma', addr, data))
        if not isinstance(data, bytes):
            raise AssertionError('device write must receive bytes')
        backing, part = self.span(self.device, addr, len(data))
        backing[part] = data

    def reg_write(self, addr, value):
        self.log.append(('reg', addr, value))
        self.regs[addr] = value

    def snapshot(self):
        return {base: bytes(buf) for base, buf in self.host.items()}, self.regs.copy()

    def complete(self, length=44):
        return complete_event(
            self.q, length, 9, 0xa7, read=self.read, host_bytes=self.host_bytes,
            device_write=self.device_write, reg_write=self.reg_write,
        )


class CompleteEventTest(unittest.TestCase):
    def test_wraparound_order_and_shared_aliases(self):
        for length in (40, 41, 43, 44):
            with self.subTest(length=length):
                f = Fixture()
                host, regs = f.snapshot()
                payload = (struct.pack('<I', 0x38000000 | length) + bytes(28)
                           + struct.pack('<H', length - 32) + bytes((0, 0, 4, 9, 0, 0)))
                if length >= 41:
                    payload += bytes([0xa7]) + bytes(length - 41)
                ctrl = struct.pack('<I', 0xc0000000 | (length << 16))
                base, reg = f.q['desc'], f.q['bar'] + 12
                cut = f.cpu_desc + 4 - base
                host[base] = host[base][:cut] + ctrl + host[base][cut + 4:]
                host[f.cpu_page] = payload + host[f.cpu_page][length:]
                regs[reg] = 0

                self.assertEqual(f.complete(length), dict(
                    index=511, cpu_page=f.cpu_page, dma_page=f.dma_page,
                    descriptor_dma=f.dma_desc, length=length, next_index=0,
                    origin='modeled',
                ))
                writes = [('dma', f.dma_page, payload),
                          ('dma', f.dma_desc + 4, ctrl), ('reg', reg, 0)]
                self.assertEqual([op for op in f.log if op[0] != 'host'], writes)
                verified = f.log[f.log.index(writes[-1]) + 1:]
                self.assertIn(('host', f.cpu_page, length), verified)
                self.assertIn(('host', f.cpu_desc + 4, 4), verified)
                self.assertEqual(f.snapshot(), (host, regs))

    def test_rejects_bad_posting_before_mutation(self):
        for fault in ('done', 'dma base', 'cpu base', 'wrong path', 'buf1',
                      'info', 'capacity', 'length disagreement', 'precompleted segment', 'alias'):
            with self.subTest(fault=fault):
                f = Fixture()
                ctrl_addr = f.cpu_desc + 4
                patches = {
                    'done': ((ctrl_addr, 4, f.read(ctrl_addr, 4) | (1 << 31)),),
                    'dma base': ((f.q['q'] + 104, 8, f.q['dma'] + 16),),
                    'cpu base': ((f.q['q'] + 32, 8, f.q['desc'] + 16),),
                    'wrong path': ((f.cpu_desc, 4, f.dma_page + 4),),
                    'buf1': ((f.cpu_desc + 8, 4, 1),),
                    'info': ((f.cpu_desc + 12, 4, 1),),
                    'capacity': ((ctrl_addr, 4, 43 << 16), (f.entry + 32, 2, 43)),
                    'length disagreement': ((f.entry + 32, 2, 2047),),
                    'precompleted segment': ((ctrl_addr, 4, (2048 << 16) | (1 << 30)),),
                    'alias': ((f.entry + 16, 8, f.q['dma']),
                              (f.cpu_desc, 4, f.q['dma'])),
                }
                for patch in patches[fault]:
                    f.put(*patch)
                before = f.snapshot()
                with self.assertRaises(ValueError):
                    f.complete()
                self.assertFalse(any(op[0] in ('dma', 'reg') for op in f.log))
                self.assertEqual(f.snapshot(), before)


if __name__ == '__main__':
    unittest.main()
