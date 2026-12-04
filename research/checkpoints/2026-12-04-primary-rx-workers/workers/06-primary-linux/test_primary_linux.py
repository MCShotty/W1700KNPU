"""Independent, stdlib-only checks. These byte arrays are unit test data, never poll inputs."""
from dataclasses import replace
from struct import pack, pack_into
import unittest

import primary_linux_checks as c


HEAD, VA = 511, 0xffffffc041000000
ETH = bytes.fromhex('02000000000202000000000188b5')
RXD = bytes.fromhex('6000001000000000800000000000000000000000000000000000000000000000')
MARKER1 = ETH + bytes.fromhex('5a5b58595e5f5c5d52535051565754554a4b48494e4f4c4d42434041464744457a7b78797e7f7c7d72737071767774756a6b')


def ring_for(slot):
    return bytes(511*24) + slot


def publication():
    old = bytes(12) + pack('<I', 0x87200000) + bytes(8)
    done = pack('<6I', 0x203000c1, 0x20010011, 0x12340542, 0x87200000, 0, 0)
    page = RXD + MARKER1 + b'\xa5'*(4096-96)
    empty = c.Cut(ring_for(old), b'\xa5'*4096, HEAD)
    return empty, empty, c.Cut(ring_for(old[:4]+done[4:]), page, HEAD), c.Cut(ring_for(done), page, 0)


def memory(cut, queued=1, buf=VA):
    q, e = bytearray(128), bytearray(512*40)
    pack_into('<H', q, 44, 511)
    pack_into('<I', q, 52, queued)
    pack_into('<Q', e, 511*40, buf)
    pack_into('<Q', e, 511*40+16, 0x87200000)
    pack_into('<H', e, 511*40+32, 1800)
    return c.HostMemory(bytes(q), bytes(e), cut.ring, bytes(4096), cut.page, (bytes(4096),))


class PublicationTests(unittest.TestCase):
    def test_known_frame(self):
        self.assertEqual(c.wire(0), RXD+ETH+bytes(range(50)))
        self.assertEqual(c.wire(1), RXD+MARKER1)
        self.assertEqual(len(MARKER1), 64)
        self.assertNotEqual(c.wire(0)[32:], c.wire(1)[32:])
        self.assertEqual(c.next_index(511), 0)

    def test_wrap_cuts(self):
        c.check_publication(HEAD, 1, *publication())

    def test_reject_mixed_or_premature_cuts(self):
        old, early, pre, done = publication()
        mutated = ((old, replace(early, page=done.page), pre, done),
                   (old, early, replace(pre, ring=done.ring), done),
                   (old, early, pre, replace(done, producer=HEAD)),
                   (old, early, pre, replace(done, ring=b'\x01'+done.ring[1:])),
                   (old, early, pre, replace(done, page=done.page[:-1]+b'\x00')))
        for i, cuts in enumerate(mutated):
            with self.subTest(i=i), self.assertRaises(c.HandoffError):
                c.check_publication(HEAD, 1, *cuts)
        with self.assertRaises(c.HandoffError):
            c.check_publication(HEAD, 0, *publication())

    def test_wrong_singleton_count(self):
        old, early, pre, done = publication()
        bad = bytearray(done.ring)
        pack_into('<I', bad, 511*24+4, 0x40010011)
        with self.assertRaises(c.HandoffError):
            c.check_publication(HEAD, 1, old, early, pre, replace(done, ring=bytes(bad)))

    def test_explicit_primary_ownership_and_recycle(self):
        empty = bytes.fromhex('ffffffff0000000000000000')
        item = bytes.fromhex('070000001100600060002201')
        owned_item = item[:10]+b'\x23'+item[11:]
        initial = c.Source(empty*73 + item + empty*438, 73, 16383, 7, 65535, (0,)*6)
        owned = replace(initial, fifo=empty*73 + owned_item + empty*438)
        pending = replace(owned, counters=(0, 1, 0, 0, 0, 0))
        retired = c.Source(empty*512, 74, 0, 8, 7, (1, 1, 0, 0, 1, 0))
        c.check_source(73, initial, owned, pending, pending, retired)
        with self.assertRaises(c.HandoffError):
            c.check_source(73, initial, owned, replace(pending, free_id=7), pending, retired)
        with self.assertRaises(c.HandoffError):
            c.check_source(73, initial, initial, pending, pending, retired)


class PollTests(unittest.TestCase):
    def test_admission_truth_table(self):
        for owned in (False, True):
            for has_buffer in (False, True):
                self.assertEqual(c.admission(owned, 0, has_buffer), ((), False))
                want = (('ctrl', 'dmb', 'info'), has_buffer) if owned else (('ctrl',), False)
                self.assertEqual(c.admission(owned, 1, has_buffer), want)

    def test_real_retention_oracle(self):
        old, _, pre, done = publication()
        for cut, mode, count, buf, trace in ((old, 'posted', 1, VA, ('ctrl',)),
                                             (pre, 'posted', 1, VA, ('ctrl',)),
                                             (done, 'no-credit', 0, VA, ()),
                                             (done, 'no-buffer', 1, 0, ('ctrl', 'dmb', 'info'))):
            with self.subTest(mode=mode, owner=cut.slot(HEAD)[0] & 1):
                before = memory(cut, count, buf)
                row = c.Poll('mt76_npu_fill_rx_queue', trace, (), (), None)
                c.check_poll(HEAD, 1, cut, VA, mode, before, before, row)
                with self.assertRaises(c.HandoffError):
                    c.check_poll(HEAD, 1, cut, VA, mode, before, replace(before, skb=b'x'+before.skb[1:]), row)
                with self.assertRaises(c.HandoffError):
                    c.check_poll(HEAD, 1, cut, VA, mode, before, before, replace(row, services=('napi_build_skb',)))
                with self.assertRaises(c.HandoffError):
                    c.check_poll(HEAD, 1, cut, VA, mode, before, before, replace(row, frontier='ieee80211_rx_list'))

    def test_success_requires_credit_native_geometry_and_readback(self):
        _, _, _, done = publication()
        before = memory(done)
        q = bytearray(before.queue)
        pack_into('<H', q, 44, 0)
        pack_into('<I', q, 52, 0)
        off = 511*40
        after = replace(before, queue=bytes(q), entries=before.entries[:off]+bytes(8)+before.entries[off+8:])
        linear = c.Linear((64, 64, 0, VA+32, 0, 2696, 1, 2412, 0), VA, ((0x41c00000, VA+32, 64),),
                          MARKER1+b'\xa5'*(4096-64))
        row = c.Poll('ieee80211_rx_list', ('ctrl', 'dmb', 'info'),
                     ('__dma_sync_single_for_cpu', 'napi_build_skb', 'skb_pull', 'regmap_write', 'ieee80211_rx_list'),
                     (0,), linear)
        c.check_poll(HEAD, 1, done, VA, 'posted', before, after, row)
        mutations = (replace(row, credit=(511,)), replace(row, trace=('ctrl', 'info', 'dmb')),
                     replace(row, linear=None), replace(row, linear=replace(linear, head_pointer=VA+32)),
                     replace(row, linear=replace(linear, copies=((0x41c00000, VA, 64),))),
                     replace(row, linear=replace(linear, output=ETH+bytes(range(50))+b'\xa5'*(4096-64))))
        for i, bad in enumerate(mutations):
            with self.subTest(i=i), self.assertRaises(c.HandoffError):
                c.check_poll(HEAD, 1, done, VA, 'posted', before, after, bad)
        with self.assertRaises(c.HandoffError):
            c.check_poll(HEAD, 1, done, VA, 'posted', before, replace(after, entries=before.entries), row)
        with self.assertRaises(c.HandoffError):
            c.check_poll(HEAD, 1, done, VA, 'posted', memory(publication()[0]), after, row)


if __name__ == '__main__':
    unittest.main()
