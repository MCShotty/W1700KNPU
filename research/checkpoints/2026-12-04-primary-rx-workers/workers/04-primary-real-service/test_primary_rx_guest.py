"""Pure model/decoder checks and opt-in checked RV32 service tests."""
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from primary_rx_cases import EMPTY, Plan, cleanup_stores, payload, record, scheduler_args
import primary_rx_guest as guest


STAGE_CACHE = os.environ.get('PRIMARY_RX_VIEWS')
PRIMARY_CACHE = os.environ.get('PRIMARY_RX_PRIMARY_VIEWS')


def jal(pc, target, rd=0):
    """Encoding for a structural unit test only, not an emulated image."""
    imm = (target - pc) & 0x1fffff
    return struct.pack('<I', ((imm >> 20) << 31) | (((imm >> 1) & 0x3ff) << 21) |
                       (((imm >> 11) & 1) << 20) | (imm & 0xff000) | (rd << 7) | 0x6f)


class Contract(unittest.TestCase):
    def test_primary_input_and_ninth_arg(self):
        self.assertEqual(record(0), bytes.fromhex('070000001100600060002301'))
        self.assertEqual(EMPTY, b'\xff' * 4 + b'\0' * 8)
        self.assertEqual(len(payload(0)), 96)
        self.assertEqual(struct.unpack_from('<I', payload(0))[0], 0x10000060)
        self.assertNotEqual(payload(0), payload(1))
        self.assertEqual(scheduler_args(0x47000000, 0, 0), [0x87003880, 96, 0, 17, 1, 8, 96, 1, 0x12340542])
        self.assertEqual(scheduler_args(0x47000000, 1, 1), [0x87004080, 96, 1, 17, 1, 8, 96, 1, 0x13340542])
        self.assertEqual(cleanup_stores(0x1000), [(0x1000, 4, 0xffffffff), (0x1004, 4, 0), (0x1008, 2, 0),
                                                (0x100b, 1, 0), (0x100a, 1, 0)])

    def test_non_native_link_is_derived_not_guessed(self):
        self.assertEqual(guest.jal_ra_target(0x8400a570, 0x34e050ef), 0x8400f8be)
        self.assertEqual(guest.jal_ra_target(0x8400a58c, 0xf82fa0ef), 0x84004d0e)
        self.assertIsNone(guest.jal_ra_target(0x8400a570, 0x34e0506f))
        pc, target = 0x84055238, guest.PUBLISH
        diff = target - pc
        hi = (diff + 0x800) & ~0xfff
        words = struct.pack('<II', (hi & 0xfffff000) | 0x97, (((diff - hi) & 0xfff) << 20) | 0x80e7)

        def read(addr, n):
            return int.from_bytes(words[addr-pc:addr-pc+n], 'little')

        self.assertEqual(guest.call_return(read, pc, pc+4, target), pc+8)
        self.assertIsNone(guest.call_return(read, pc-4, pc+4, target))
        self.assertIsNone(guest.call_return(read, pc, pc+4, guest.FREE))
        self.assertEqual(guest.call_return(lambda a, n: 0x2011, None, pc, pc+4), pc+2)  # c.jal +4
        self.assertEqual(guest.call_return(lambda a, n: 0x3ffd, None, pc, pc-2), pc+2)  # c.jal -2
        self.assertIsNone(guest.call_return(lambda a, n: 0xa011, None, pc, pc+4))  # c.j, no link

    def test_linked_window_rejects_off_scope_edit_and_absent_defer(self):
        base, entry = 0x84000000, 0x84055200
        parent = bytes(0x56000)
        s, o = guest.PUBLIC - base, entry - base
        hook = jal(guest.PUBLIC, entry)
        body = jal(entry, guest.DEFER_SITE)
        meta = dict(site=guest.PUBLIC, entry=entry, body_bytes=len(body), hook=hook.hex(),
                    body_sha256=sha256(body).hexdigest(), parent_code=sha256(parent).hexdigest())
        child = parent[:s] + hook + parent[s+4:o] + body + parent[o+len(body):]
        self.assertEqual(guest._candidate_text(child, parent, meta, base), (entry, entry+4))
        with self.assertRaisesRegex(ValueError, 'staged parent'):
            guest._candidate_text(child[:s+4] + b'\xff' + child[s+5:], parent, meta, base)
        nop = bytes.fromhex('13000000')
        with self.assertRaisesRegex(ValueError, 'no-link edge'):
            guest._candidate_text(child[:o] + nop + child[o+4:], parent,
                                  dict(meta, body_sha256=sha256(nop).hexdigest()), base)

    def test_busy_empty_budgets_and_held_are_distinct(self):
        a, b = Plan(0, 'busy'), Plan(1, 'busy')
        self.assertEqual((a.drained, b.drained), (0, 1))
        self.assertEqual(a.attempts[0].producer_writes, (511, 0))
        self.assertEqual(a.attempts[0].events(), ('stats+24', 'scheduler', 'stats+8c', 'lookahead', 'stats+ec',
                                                  'producer', 'producer', 'scheduler-return',
                                                  'defer-site', 'defer-tail', 'native-epilogue'))
        self.assertIn('stats+6c', b.attempts[0].events())
        self.assertIn('stats+18', b.attempts[0].events())
        h = Plan(0, 'held').attempts[0]
        self.assertIsNone(h.word)
        self.assertNotIn('scheduler-return', h.events(True))
        self.assertEqual(h.events(True)[-2:], ('stats+34', 'gdma-held'))
        self.assertEqual(Plan(1, 'empty').turns[0].empty_probe, 0)
        for lane, n in ((0, 256), (1, 1)):
            with self.subTest(lane=lane):
                p = Plan(lane, 'budget')
                self.assertEqual((p.offered, p.drained), (257, n))
                self.assertIsNone(p.turns[0].empty_probe)
                self.assertEqual(len({a.host for a in p.attempts}), n)
        with self.assertRaises(ValueError):
            Plan(2, 'ok')

    def test_retry_retains_only_the_lane_zero_refused_identity(self):
        a, b = Plan(0, 'retry'), Plan(1, 'retry')
        self.assertEqual([(x.ordinal, x.host, x.result, x.retire) for x in a.attempts],
                         [(0, 511, 'ok', True), (1, 0, 'busy', False), (1, 0, 'ok', True)])
        self.assertEqual([(x.ordinal, x.host, x.result, x.retire) for x in b.attempts],
                         [(0, 0, 'busy', True), (1, 0, 'ok', True)])
        self.assertEqual([(t.drained, t.host) for t in a.turns], [(1, 0), (2, 1)])
        self.assertEqual((a.fifo_at(0), a.fifo_at(1), a.fifo_at(2)), (511, 0, 1))

    def test_cli_selects_checked_caches(self):
        stage, primary = Mock(), Mock()
        out = StringIO()
        with patch.object(guest, 'stage_modules', return_value=(stage, None)), patch.object(guest, 'primary_module', return_value=primary), \
             patch.object(guest, 'qualify', return_value=[{'case': 'empty'}]) as run, redirect_stdout(out):
            self.assertEqual(guest.main(['--views', '/stage', '--primary-views', '/primary', '--pair', 'primary',
                                         '--lane', '1', '--empty']), 0)
        stage.inputs.assert_called_once_with(Path('/stage'))
        primary.inputs.assert_called_once_with(Path('/primary'))
        run.assert_called_once_with(stage.inputs.return_value, primary=primary.inputs.return_value,
                                    pairs=('primary',), lanes=(1,), cases=('empty',))
        self.assertEqual(json.loads(out.getvalue()), {'case': 'empty'})


class Rows:
    def assert_matrix(self, rows):
        status = {
            'ok': (['0x0', '0x0'], ['0x0']),
            'busy': (['0xffffffff'], ['0xffffffff']),
            'empty': ([], []),
            'retry': (['0x0', '0xffffffff', '0x0'], ['0xffffffff', '0x0']),
            'held': ([None], [None]),
        }
        drained = {'ok': (2, 1), 'busy': (0, 1), 'empty': (0, 0), 'retry': (2, 2), 'held': (0, 0)}
        producer = {'ok': ([511, 1], [511, 0]), 'busy': ([0, 0], [0, 0]), 'empty': ([511, 511], [511, 511]),
                    'retry': ([511, 1], [0, 1]), 'held': ([511, 511], [511, 511])}
        pulses = {'ok': ([0, 1], [0]), 'busy': ([511, 0], [511, 0]), 'empty': ([], []),
                  'retry': ([0, 511, 0, 1], [511, 0, 1]), 'held': ([], [])}
        for row in rows:
            lane, case, view = row['lane'], row['case'], row['view']
            with self.subTest(view=view, lane=lane, case=case):
                words, n = status[case][lane], drained[case][lane]
                ok, busy, live = words.count('0x0'), words.count('0xffffffff'), case == 'held'
                self.assertEqual(row['scheduler_words'], words)
                self.assertEqual(row['scheduler_attempts'], len(words))
                self.assertEqual(row['scheduler_returns'], len(words) - int(live))
                def expected_ret(w):
                    if w is None:
                        return None
                    if row['view'] != 'selected':
                        return '0x8405416e'  # Shared rv32 C scheduler epilogue, independent of status and lane.
                    return hex((guest.SUCCESS_RET if w == '0x0' else guest.BUSY_RET)[lane])
                self.assertEqual(row['scheduler_native_rets'], [expected_ret(w) for w in words])
                if view != 'primary':
                    self.assertEqual(row['scheduler_links'], ['0x8400a574'] * len(words))
                self.assertEqual(row['drained'], n)
                self.assertEqual(row['free_count'], n)
                self.assertEqual(row['fifo_cursor'], [511, (511 + n) % 512])
                self.assertEqual(row['gdma_launches'], ok + int(live))
                self.assertEqual(row['gdma_copies'], ok)
                self.assertEqual(bool(row['held_pc']), live)
                self.assertEqual(row['host_producer'], producer[case][lane])
                self.assertEqual(row['host_producer_writes'], pulses[case][lane])
                self.assertEqual(row['defer_trace'], list(map(hex, guest.DEFER_PATH)) if not lane and busy else [])
                want = {'+0x14': n, '+0x18': n, '+0x24': len(words), '+0x28': 0, '+0x2c': 0, '+0x30': ok,
                        '+0x38': ok, '+0x6c': busy if lane else 0, '+0x8c': len(words), '+0xec': busy}
                if live:
                    self.assertIn(row['stats_delta']['+0x34'], (0, 1))  # compared to direct selected measurement in guest
                else:
                    want['+0x34'] = ok
                for off, delta in want.items():
                    self.assertEqual(row['stats_delta'][off], delta, off)
                self.assertEqual(row['stats_tables']['shared']['+0x18'], n)
                self.assertEqual(row['stats_tables'][f'lane{1-lane}']['+0x24'], 0)
                if case == 'retry':
                    first, second = row['boundaries']
                    self.assertEqual((first['attempts'], first['free_count'], first['fifo_cursor'], first['host_producer'],
                                      first['gdma_copies']), (2-lane, 1, 0, 0, 1-lane))
                    self.assertEqual((second['free_count'], second['fifo_cursor'], second['host_producer']), (2, 1, 1))

    def assert_budget(self, rows):
        for row, n in zip(rows, (256, 1), strict=True):
            self.assertEqual((row['offered'], row['drained'], row['scheduler_returns'], row['gdma_copies'], row['free_count']),
                             (257, n, n, n, n))
            self.assertEqual(row['fifo_cursor'], [511, n-1])
            self.assertEqual(row['host_producer_writes'], list(range(n)))


@unittest.skipUnless(STAGE_CACHE, 'set PRIMARY_RX_VIEWS to the checked stage runtime cache')
class CheckedControls(Rows, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.views = guest.stage_modules()[0].inputs(STAGE_CACHE)

    def test_real_control_matrix(self):
        rows = guest.qualify(self.views)
        self.assertEqual(len(rows), 30)
        self.assert_matrix(rows)

    def test_real_budget(self):
        self.assert_budget(guest.qualify(self.views, pairs=('consumer',), cases=('budget',)))

    def test_rejects_changed_runtime_data_before_guest(self):
        bad = list(self.views)
        code, data = bad[0]
        bad[0] = (code, bytes([data[0] ^ 1]) + data[1:])
        with patch.object(guest, '_primary_type') as make:
            with self.assertRaisesRegex((ValueError, RuntimeError, AssertionError), 'Unrecognized runtime pair'):
                guest.qualify(bad, cases=('empty',))
            make.assert_not_called()


@unittest.skipUnless(STAGE_CACHE and PRIMARY_CACHE, 'set both checked cache paths to test the revised source')
class CheckedSource(Rows, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.views = guest.stage_modules()[0].inputs(STAGE_CACHE)
        cls.pv = guest.primary_module()
        cls.primary = cls.pv.inputs(PRIMARY_CACHE)

    def test_linked_source_matrix(self):
        rows = guest.qualify(self.views, primary=self.primary, pairs=('primary',))
        self.assertEqual(len(rows), 10)
        self.assert_matrix(rows)
        meta = self.pv.get(self.pv.HERE / 'PRIMARY_PAIR.json')['build']
        for row in rows:
            for link in row['scheduler_links']:
                self.assertIn(int(link, 16), range(meta['entry'], meta['entry'] + meta['body_bytes']))

    def test_linked_source_budget(self):
        self.assert_budget(guest.qualify(self.views, primary=self.primary, pairs=('primary',), cases=('budget',)))

    def test_mixed_primary_pair_rejected_before_guest(self):
        selected, (code, _) = self.primary
        with patch.object(guest, '_primary_type') as make:
            with self.assertRaisesRegex((ValueError, RuntimeError, AssertionError), 'Unrecognized primary loader CODE/DATA'):
                guest.qualify(self.views, primary=(selected, (code, selected[1])), pairs=('primary',), cases=('empty',))
            make.assert_not_called()


if __name__ == '__main__':
    unittest.main()
