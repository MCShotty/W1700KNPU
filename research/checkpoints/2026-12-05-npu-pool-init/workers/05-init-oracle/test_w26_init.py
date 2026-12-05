"""Offline synthetic record tests; no native execution or helper substitution."""

from dataclasses import replace
from itertools import islice
from struct import pack, pack_into
import unittest

from w26_init import (
    CheckError, Checker, Fixture, Layout, MAX_REGIONS, MAX_SNAPSHOT_BYTES,
    Region, expected_events, verify,
)

# Literal side of the test, deliberately not imported from the oracle plan.
SETUP = (
    (0x3E901B9C, 0x1C), (0x3E901BA0, 0), (0x3E901BA8, 0x1D), (0x3E901BAC, 0),
    (0x3E901BB8, 0x13), (0x3E901BBC, 0), (0x3E901BC4, 0x14), (0x3E901BC8, 0),
)
SLOT = 0x3E90469C


def scene(permuted=False):
    if permuted:
        layout = Layout(0x462A0120, 0x46200052, 0x46240182, 0x461C0040, 0x3E9015A8, 32)
        sp, link = 0x46402080, 0x46510220
    else:
        layout = Layout(0x46200020, 0x46220042, 0x46240060, 0x46260080, 0x3E9013A8, 32)
        sp, link = 0x46400FC0, 0x46510000
    globals_ = bytearray(b'\xbd' * 0x1000)
    pack_into('<I', globals_, 0xB9C, 0x1C)  # one required same-value setup store
    slot = bytearray(b'\xed' * 64)
    pack_into('<I', slot, 0x1C, layout.resident)
    regions = [Region('globals', 0x3E901000, bytes(globals_)),
               Region('slot', 0x3E904680, bytes(slot)),
               Region('opaque', layout.pointee_1d - 16, bytes(range(96))),
               Region('unrelated', 0x46100000, b'\x4f' * 99)]
    for name, base, size, byte in (
        ('first', layout.table_8a, 0x8000, 0x81),
        ('second', layout.table_12, 0xE000, 0x82),
        ('scratch', layout.resident, 0xE000, 0 if permuted else 0x83),
    ):
        data = (b'\x79' * 16 + bytes(range(0x91, 0xA1)) + bytes([byte]) * size +
                bytes(range(0xC1, 0xD1)) + b'\x62' * 19)
        regions.append(Region(name, base - 32, data))
    return Fixture(layout, sp, link, tuple(reversed(regions)))


def observed(f):
    """Synthetic records in execution order, not replay of expected_events()."""
    d, gp, frame = f.layout, f.layout.gp, f.sp - 16
    yield ('entry', 0x84004E76, f.link, f.sp, gp)
    for addr, value in SETUP:
        yield ('w', addr, 4, value)
    yield ('get', 0x84004EC8, 0x84005200, 0x8A, 0x84004ECA, frame, gp)
    yield ('got', 0x84004ECA, d.table_8a, frame, gp)
    yield ('w', gp + 0x7E0, 4, d.table_8a)
    for i in range(0x4000):
        yield ('w', d.table_8a + i * 2, 2, i)
    yield ('w', 0x3E901BA4, 2, 0)
    yield ('w', gp + 0x7D8, 2, 0)
    yield ('get', 0x84004EEC, 0x84005200, 0x12, 0x84004EEE, frame, gp)
    yield ('got', 0x84004EEE, d.table_12, frame, gp)
    yield ('w', gp + 0x7DC, 4, d.table_12)
    for i in range(0x7000):
        yield ('w', d.table_12 + i * 2, 2, i)
    yield ('r', SLOT, 4, d.resident)
    for i in range(0x7000):
        yield ('w', d.resident + i * 2, 2, 0)
    yield ('get', 0x84004F2A, 0x84005200, 0x1D, 0x84004F2C, frame, gp)
    yield ('got', 0x84004F2C, d.pointee_1d, frame, gp)
    yield ('w', 0x3E901BC0, 4, d.pointee_1d)
    yield ('w', 0x3E901BB4, 2, 0)
    yield ('w', gp + 0x7EC, 2, 0)
    yield ('return', 0x84004F48, f.link, 0, f.sp, gp)


def readback(f):
    """Independent synthetic poststate, not generated from any event stream."""
    d = f.layout
    mem = {r.name: (r.base, bytearray(r.data)) for r in f.before}

    def put(addr, blob):
        for base, data in mem.values():
            off = addr - base
            if 0 <= off <= len(data) - len(blob):
                data[off:off + len(blob)] = blob
                return
        raise AssertionError('bad test address')

    for addr, value in (*SETUP, (d.gp + 0x7E0, d.table_8a), (d.gp + 0x7DC, d.table_12),
                        (0x3E901BC0, d.pointee_1d)):
        put(addr, pack('<I', value))
    for addr in (0x3E901BA4, d.gp + 0x7D8, 0x3E901BB4, d.gp + 0x7EC):
        put(addr, b'\0\0')
    for base, count in ((d.table_8a, 0x4000), (d.table_12, 0x7000)):
        blob = bytearray(2 * count)
        blob[::2] = bytes(i & 0xFF for i in range(count))
        blob[1::2] = bytes(i >> 8 for i in range(count))
        put(base, blob)
    put(d.resident, bytes(0xE000))
    return tuple(Region(name, base, bytes(data)) for name, (base, data) in reversed(mem.items()))


def splice(f, ordinal, remove, insert=()):
    stream = observed(f)
    yield from islice(stream, ordinal)
    for _ in range(remove):
        next(stream)
    yield from insert
    yield from stream


def flipped(regions, address):
    out, found = [], False
    for r in regions:
        off = address - r.base
        if 0 <= off < len(r.data):
            data = r.data[:off] + bytes([r.data[off] ^ 0xFF]) + r.data[off + 1:]
            r, found = replace(r, data=data), True
        out.append(r)
    if not found:
        raise AssertionError('bad test byte')
    return tuple(out)


class InitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f, cls.permuted = scene(), scene(permuted=True)
        cls.post, cls.permuted_post = readback(cls.f), readback(cls.permuted)

    def test_complete_frame_and_permutation(self):
        one = verify(self.f, observed(self.f), iter(self.post))
        push = Checker(self.permuted)
        for event in observed(self.permuted):
            push.feed(event)
        two = push.finish(self.permuted_post)
        for result, f in ((one, self.f), (two, self.permuted)):
            self.assertEqual((result.events, result.writes, result.reads, result.selectors),
                             (73752, 73743, 1, 3))
            self.assertEqual(result.compared_bytes, sum(len(r.data) for r in f.before))
            self.assertEqual(result.compared_bytes - result.untouched_bytes, 147508)
            self.assertRegex(result.trace_sha256, '^[0-9a-f]{64}$')
            self.assertRegex(result.data_sha256, '^[0-9a-f]{64}$')
        self.assertNotEqual(one.trace_sha256, two.trace_sha256)  # address-sensitive, both valid
        self.assertNotEqual(one.data_sha256, two.data_sha256)
        with self.assertRaisesRegex(CheckError, 'closed'):
            push.finish(self.permuted_post)
        n = 45073
        self.assertEqual(next(islice(expected_events(self.f), n, n + 1)),
                         ('r', SLOT, 4, self.f.layout.resident))

    def test_true_selector_binding(self):
        for ordinal, field, wrong in (
            (9, 1, 0x84004ECC), (9, 2, 0x84004CCC), (9, 3, 0x12), (9, 4, 0x84004ECC),
            (9, 5, self.f.sp), (10, 1, 0x84004ECC), (10, 2, self.f.layout.table_12),
            (16398, 4, 0x84004ECA), (73746, 3, 0x12), (73747, 2, self.f.layout.resident),
        ):
            with self.subTest(ordinal=ordinal, field=field):
                event = list(next(islice(observed(self.f), ordinal, ordinal + 1)))
                event[field] = wrong
                with self.assertRaisesRegex(CheckError, rf'effect #{ordinal}\b.*selector'):
                    verify(self.f, splice(self.f, ordinal, 1, (tuple(event),)), self.post)

    def test_order_width_and_role_not_just_final_bytes(self):
        d = self.f.layout
        for ordinal, remove, insert in (
            (1, 1, (('w', 0x3E901B9C, 2, 0x1C),)),
            (12, 2, (('w', d.table_8a, 4, 0x00010000),)),  # same bytes as two SHs
            (12, 1, (('w', d.table_12, 2, 0),)),          # legitimate other span, wrong role
            (13, 1, (('w', d.table_8a + 2, 2, True),)),   # bool is not an RV32 value record
            (16396, 2, (('w', d.gp + 0x7D8, 2, 0), ('w', 0x3E901BA4, 2, 0))),
            (45073, 1, (('r', SLOT, 2, d.resident),)),
            (73749, 1, (('w', 0x3E901BB4, 4, 0),)),
        ):
            with self.subTest(ordinal=ordinal, insert=insert):
                with self.assertRaisesRegex(CheckError, rf'effect #{ordinal}\b'):
                    verify(self.f, splice(self.f, ordinal, remove, insert), self.post)

    def test_same_value_writes_are_required_once(self):
        f = self.permuted  # resident was already all-zero
        with self.assertRaisesRegex(CheckError, r'effect #1\b'):
            verify(f, splice(f, 1, 1), self.permuted_post)
        with self.assertRaisesRegex(CheckError, r'effect #45074\b.*resident zero fill'):
            verify(f, splice(f, 45074, 1), self.permuted_post)
        with self.assertRaisesRegex(CheckError, r'effect #45075\b.*resident zero fill'):
            verify(f, splice(f, 45075, 0, (('w', f.layout.resident, 2, 0),)), self.permuted_post)

    def test_public_frame_and_stream_bound(self):
        f = self.f

        def bad_entry():
            yield ('entry', 0x84004ED2, f.link, f.sp, f.layout.gp)
            self.fail('read beyond first wrong record')

        def extra():
            yield from observed(f)
            yield ('w', f.layout.resident, 2, 0)
            self.fail('read beyond first excess record')

        with self.assertRaisesRegex(CheckError, 'public entry'):
            verify(f, bad_entry(), self.post)
        with self.assertRaisesRegex(CheckError, r'effect #73751.*missing return'):
            verify(f, islice(observed(f), 73751), self.post)
        with self.assertRaisesRegex(CheckError, r'effect #73752.*extra event'):
            verify(f, extra(), self.post)
        for target, result, sp in ((f.link + 2, 0, f.sp), (f.link, 1, f.sp), (f.link, 0, f.sp - 16)):
            event = ('return', 0x84004F48, target, result, sp, f.layout.gp)
            with self.subTest(event=event), self.assertRaisesRegex(CheckError, 'public return'):
                verify(f, splice(f, 73751, 1, (event,)), self.post)
        push = Checker(f)
        with self.assertRaises(CheckError):
            push.feed(next(bad_entry()))
        with self.assertRaisesRegex(CheckError, 'closed'):
            push.feed(next(observed(f)))

    def test_complete_memory_even_with_exact_trace(self):
        d = self.f.layout
        for address, label in (
            (d.table_8a - 1, 'left canary'), (d.table_12 + 0xE00F, 'right canary'),
            (d.resident - 16, 'left canary'), (d.table_12 + 0xDFFF, 'table_12'),
            (d.resident + 0xDFFE, 'resident zero fill'), (0x3E901BA6, 'untouched'),
            (SLOT + 3, 'untouched'), (d.pointee_1d + 21, 'untouched'),
            (d.table_8a - 32, 'untouched'), (0x46100062, 'untouched'),
        ):
            with self.subTest(address=hex(address)):
                corrupt = flipped(self.post, address)
                with self.assertRaisesRegex(CheckError, rf'{label} byte at {address:#010x}'):
                    verify(self.f, observed(self.f), corrupt)
        with self.assertRaisesRegex(CheckError, 'region set'):
            verify(self.f, observed(self.f), (r for r in self.post if r.name != 'unrelated'))
        short = tuple(replace(r, data=r.data[:-1]) if r.name == 'unrelated' else r for r in self.post)
        with self.assertRaisesRegex(CheckError, 'identity/base/extent'):
            verify(self.f, observed(self.f), short)

    def test_bad_pre_use_fixtures_rejected_without_events(self):
        f, d = self.f, self.f.layout
        for edit, error in (
            ({'resident': 0}, 'nonzero aligned'), ({'table_12': d.table_12 | 1}, 'aligned'),
            ({'table_8a': 0xFFFFFFE0}, 'outside RV32'), ({'table_8a': 2}, 'outside RV32'),
            ({'table_12': d.table_8a + 0x8010}, 'spans overlap'),
            ({'pointee_1d': d.resident}, 'spans overlap'),
            ({'gp': 0x3E901BA4 - 0x7D8}, 'spans overlap'),
            ({'pointee_1d_size': 81}, 'no complete span'),
        ):
            with self.subTest(edit=edit), self.assertRaisesRegex(CheckError, error):
                replace(f, layout=replace(d, **edit))
        short_guard = tuple(replace(r, data=r.data[:-20]) if r.name == 'second' else r for r in f.before)
        with self.assertRaisesRegex(CheckError, 'no complete span'):
            replace(f, before=short_guard)
        for ptr in (0, d.table_12):
            wrong_slot = tuple(replace(r, data=r.data[:28] + pack('<I', ptr) + r.data[32:])
                               if r.name == 'slot' else r for r in f.before)
            with self.assertRaisesRegex(CheckError, 'must already contain'):
                replace(f, before=wrong_slot)
        with self.assertRaisesRegex(CheckError, 'regions .* overlap'):
            replace(f, before=f.before + (replace(f.before[0], name='alias'),))

    def test_snapshot_budgets(self):
        def too_many():
            for i in range(MAX_REGIONS + 1):
                yield Region(f'r{i}', 0x50000000 + i, b'\0')
            self.fail('read beyond snapshot region limit')

        def too_big():
            blob = bytes(MAX_SNAPSHOT_BYTES // 2 + 1)
            yield Region('a', 0x50000000, blob)
            yield Region('b', 0x52000000, blob)
            self.fail('read beyond snapshot byte limit')

        with self.assertRaisesRegex(CheckError, 'invalid region count'):
            replace(self.f, before=too_many())
        with self.assertRaisesRegex(CheckError, 'snapshot byte budget exceeded'):
            replace(self.f, before=too_big())


if __name__ == '__main__':
    unittest.main()
