import hashlib
import json
import unittest

from scatter_audit import audit_scatter

DATA = b'abcdefghij'
LAST = 1 << 30
DEFAULTS = dict(first_slot=3, ring_size=4, target=0x8000, max_chunk=4)


def rows(data=DATA, chunk=4):
    result = []
    for i, start in enumerate(range(0, len(data), chunk)):
        part = data[start:start + chunk]
        slot = (3 + i) % 4
        result.append(dict(slot=slot, producer=(slot + 1) % 4,
                           dma=0x1000 + start, cpu_data=part, device_data=part,
                           ctrl=LAST | (len(part) << 16), hw_ring=16, skb=i + 1))
    return result


def audit(records, data=DATA, **kwargs):
    return audit_scatter(data, records, **dict(DEFAULTS, **kwargs))


def digest(data):
    return hashlib.sha256(data).hexdigest()


class ScatterAuditTests(unittest.TestCase):
    def test_wrap_short_tail_and_source_unchanged(self):
        backing = bytearray(DATA)
        actual = audit(rows(), memoryview(backing))
        pieces = [(3, 0, 0x1000, b'abcd'), (0, 1, 0x1004, b'efgh'),
                  (1, 2, 0x1008, b'ij')]
        expected = dict(bytes=10, sha256=digest(DATA), target=0x8000,
                        chunks=[dict(slot=s, producer=p, dma=d, length=len(b),
                                     sha256=digest(b)) for s, p, d, b in pieces],
                        physical_completion=False)
        self.assertEqual(actual, expected)
        self.assertEqual(json.loads(json.dumps(actual)), expected)
        self.assertIs(actual['physical_completion'], False)
        self.assertEqual(bytes(backing), DATA)

    def test_readbacks_must_independently_match_source(self):
        for keys in [('cpu_data',), ('device_data',), ('cpu_data', 'device_data')]:
            with self.subTest(keys=keys):
                observed = rows()
                for key in keys:
                    observed[0][key] = b'abce'
                with self.assertRaises(ValueError):
                    audit(observed)
        for parts in [(b'efgh', b'abcd'), (b'abcd', b'abcd')]:
            with self.subTest(parts=parts):
                observed = rows()
                for entry, part in zip(observed, parts):
                    entry.update(cpu_data=part, device_data=part)
                with self.assertRaises(ValueError):
                    audit(observed)
        observed = rows()
        padded = b'ij' + bytes(2)
        observed[-1].update(cpu_data=padded, device_data=padded)
        with self.assertRaises(ValueError):
            audit(observed)
        repeated = b'abcdabcdij'
        self.assertEqual(audit(rows(repeated), repeated)['sha256'], digest(repeated))

    def test_live_spans_and_skb_ids(self):
        for i, key, value in [(1, 'dma', 0x1000), (1, 'dma', 0x1002),
                              (2, 'dma', 0x1001), (1, 'skb', 1)]:
            with self.subTest(index=i, field=key, value=value):
                observed = rows()
                observed[i][key] = value
                with self.assertRaises(ValueError):
                    audit(observed)
        observed = rows()
        observed[0]['dma'], observed[1]['dma'] = observed[1]['dma'], observed[0]['dma']
        self.assertEqual([c['dma'] for c in audit(observed)['chunks']],
                         [0x1004, 0x1000, 0x1008])

    def test_slots_producer_ring_and_control(self):
        ctrl = LAST | (4 << 16)
        for i, key, value in [(1, 'slot', 4), (0, 'producer', 4), (1, 'producer', 2),
                              (0, 'hw_ring', 15), (0, 'ctrl', 4 << 16),
                              (0, 'ctrl', ctrl | (1 << 31)), (0, 'ctrl', ctrl | 1),
                              (0, 'ctrl', ctrl | (1 << 32)),
                              (0, 'ctrl', LAST | (3 << 16)), (2, 'ctrl', ctrl)]:
            with self.subTest(index=i, field=key, value=value):
                observed = rows()
                observed[i][key] = value
                with self.assertRaises(ValueError):
                    audit(observed)
        observed = rows()
        for slot, entry in enumerate(observed):
            entry.update(slot=slot, producer=(slot + 1) % 4)
        with self.assertRaises(ValueError):
            audit(observed)

    def test_counts_schema_and_strict_types(self):
        good = rows()
        missing = good[0].copy()
        del missing['cpu_data']
        for observed in (good[:-1], good + good[-1:], [missing] + good[1:],
                         [dict(good[0], extra=1)] + good[1:]):
            with self.assertRaises(ValueError):
                audit(observed)
        for i, key, value in [(0, 'producer', False), (1, 'slot', False),
                              (0, 'skb', True), (0, 'skb', 0), (0, 'dma', True),
                              (0, 'dma', 0), (0, 'hw_ring', 16.0),
                              (0, 'cpu_data', bytearray(b'abcd')),
                              (0, 'device_data', memoryview(b'abcd'))]:
            with self.subTest(index=i, field=key, value=value):
                observed = rows()
                observed[i][key] = value
                with self.assertRaises(ValueError):
                    audit(observed)

    def test_32_bit_ranges(self):
        end = 1 << 32
        data = b'xy'
        observed = rows(data, 2)
        observed[0]['dma'] = end - 2
        self.assertEqual(audit(observed, data, target=end - 2, max_chunk=2)['bytes'], 2)
        for target in (-1, True, end - 1, end):
            with self.subTest(target=target), self.assertRaises(ValueError):
                audit(observed, data, target=target, max_chunk=2)
        for dma in (end - 1, end):
            observed[0]['dma'] = dma
            with self.subTest(dma=dma), self.assertRaises(ValueError):
                audit(observed, data, max_chunk=2)

    def test_chunk_size_and_global_indices(self):
        self.assertEqual(audit([], b'')['chunks'], [])
        for n in (1, 16383):
            data = bytes(n)
            self.assertEqual(audit(rows(data, n), data, max_chunk=n)['chunks'][0]['length'], n)
        for n in (0, 16384, True, 1.0):
            with self.subTest(max_chunk=n), self.assertRaises(ValueError):
                audit(rows(b'x', 1), b'x', max_chunk=n)
        for kwargs in (dict(first_slot=3.0), dict(first_slot=4), dict(ring_size=4.0),
                       dict(ring_size=0)):
            with self.subTest(**kwargs), self.assertRaises(ValueError):
                audit(rows(), **kwargs)
