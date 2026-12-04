"""Integration checks for the two identified offline loader publications."""
import json
import os
from pathlib import Path
from struct import pack, unpack
from tempfile import TemporaryDirectory
import unittest

import singleton_schedules as s


class SingletonSchedules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if home := os.getenv('RX_TEST_VIEWS'):
            from test_views import read_views
            (cls.selected, cls.ingress, cls.reader), cls.proof = read_views(home)
        else:
            from reader_build import published
            with TemporaryDirectory(prefix='singleton-schedules-') as tmp:
                (cls.selected, cls.ingress, cls.reader), cls.proof = published(Path(tmp))
        cls.result = s.run(cls.selected, cls.reader)
        cls.cases = cls.result['cases']

    def test_roles_and_schema(self):
        for a, b, error in ((self.selected, self.selected, 'Self-comparison'),
                            (self.ingress, self.reader, 'Selected image role'),
                            (self.selected, self.ingress, 'Reader image role'),
                            (self.reader, self.selected, 'Selected image role')):
            with self.assertRaisesRegex(ValueError, error):
                s.run(a, b)
        self.assertFalse(self.result['physical'])
        self.assertEqual(json.loads(json.dumps(self.result))['schema'], 'rx-singleton-schedules/2')
        self.assertEqual((self.result['primary_index'], len(self.cases)), (511, 9))

    def test_routes_marks_and_primary_publish(self):
        enqueue = ['call', 'enqueue', [s.ID, s.LENGTH, 0, 0, 1, 2, s.LENGTH]]
        expected = (('special-unmarked', 0, True), ('station-gate-open', 0, True),
                    ('station-gate-closed', 0, False), ('station-mark-1', 1, True),
                    ('station-mark-2', 2, True))
        a, head = s.r.PRIMARY + 12*511, s.r.DATA + 0x390a
        lock = s.r.LOCKPAGE
        success = s.r.STATS + 0x1000 + 0x18
        for name, mark, primary in expected:
            with self.subTest(case=name):
                case = self.cases[name]
                c, gate = case['common'], case['input']['gate']
                tape = c['tape']
                self.assertEqual(c['ret'], 0)
                self.assertEqual(enqueue in tape, primary)
                self.assertEqual(c['source_meta'], (mark << 28) | (s.TAG << 17) | (s.LENGTH << 3) | 6)
                self.assertEqual([row for row in tape if row[:2] == ['w', s.r.STATS+0x1000+0x150]],
                                 [['w', s.MARKED, 4, 0]] if mark else [])
                for image in ('selected', 'reader'):
                    self.assertEqual([row[2:] for row in case[image]['loads'] if row[1] == s.GATE], [[1, gate]])
                if primary:
                    i = tape.index(enqueue)
                    self.assertEqual(tape[i+1:i+15], [
                        ['helper', 'acquire', s.ACQUIRE, s.SEM_CELL], ['w', lock+0x1a0, 4, 0x40],
                        ['r', lock+0x20, 4, 0x10000], ['r', head, 2, 511], ['r', a+10, 1, 0x9a],
                        ['w', a+6, 2, s.LENGTH], ['w', a+8, 2, s.LENGTH], ['w', a, 4, s.ID],
                        ['w', a+4, 2, 0], ['w', a+11, 1, 0], ['w', a+10, 1, 3],
                        ['w', success, 4, 0xffff0100], ['w', head, 2, 0], ['helper', 'release', s.RELEASE, s.SEM_CELL]])
                    self.assertEqual(tape[i+15:i+17], [['w', lock+0x220, 4, 0], ['ret', 'enqueue', 0]])
                    self.assertEqual(c['primary_cursor'], 0)
                    self.assertEqual(bytes.fromhex(c['primary_slot']), pack('<IHHHBB', s.ID, 0, s.LENGTH, s.LENGTH, 3, 0))
                else:
                    self.assertEqual((c['alt_cursor'], c['primary_cursor']), (20, 511))
                self.assertEqual((c['stage_cursor'], c['stage_slot']), (127, 'ffffffff0000000000a5a5a5'))
                self.assertEqual(case['selected']['entries'], [s.r.PRODUCE])
                self.assertEqual(case['reader']['entries'], [s.r.PRODUCE, s.READER_BODY] + ([s.ENQ_BODY] if primary else []))

    def test_alternate_publish_fences_and_wrap(self):
        for name in ('station-gate-closed', 'alt-available-wrap', 'alt-release-wrap'):
            with self.subTest(case=name):
                case = self.cases[name]
                c, head = case['common'], case['input']['alt_head']
                a, tape = s.ALT + 16*head, c['tape']
                i = tape.index(['r', a, 4, 0xfe])
                next_head = 20 if head == 19 else 0
                self.assertEqual(tape[i:i+8], [
                    ['r', a, 4, 0xfe], ['fence', 0x0ff0000f], ['w', a+4, 4, s.ID],
                    ['w', a+8, 4, c['source_meta']], ['fence', 0x0ff0000f], ['w', a, 4, 4],
                    ['w', s.r.STATS+0x134, 4, 0x12350000], ['w', s.ALT_HEAD, 2, next_head]])
                self.assertEqual(unpack('<4I', bytes.fromhex(c['alt_slot'])), (4, s.ID, c['source_meta'], 0xa5a5a5a5))
                self.assertEqual(c['alt_cursor'], next_head)
                stock, new = case['selected'], case['reader']
                self.assertEqual([f[2] for f in stock['fences']], [0x84054000, 0x8405400c])
                self.assertEqual([event[1] for event in stock['detour']], [0x8400c96c])
                self.assertEqual(new['detour'], [])
                build = self.proof['build']
                self.assertEqual(new['singleton_pc'], build['symbols']['rxr_singleton'])
                seen = [f[2] for f in new['fences']]
                self.assertEqual(len(set(seen)), 2)
                self.assertTrue(all(new['singleton_pc'] <= pc < s.READER_BODY+build['body_bytes'] for pc in seen))
                for obs in (stock, new):
                    self.assertEqual([(f[0], f[3], f[4]) for f in obs['fences']],
                                     [(i+1, 4, 0x0ff0000f), (i+4, 4, 0x0ff0000f)])

    def test_isolated_release_observed_after_native_busy(self):
        case = self.cases['alt-release-wrap']
        a = s.ALT + 16*2047
        tape = case['common']['tape']
        at = tape.index(['r', a, 4, 0xfe])
        self.assertEqual(tape[at-7:at], [
            ['r', a, 4, 4], ['w', s.WAIT, 4, 0xffffffff],
            ['r', a, 4, 4], ['w', s.WAIT, 4, 0],
            ['r', a, 4, 4], ['w', s.WAIT, 4, 1],
            [s.STIMULUS, a, 4, 4, 0xfe]])
        for cohort in ('selected', 'reader'):
            obs = case[cohort]
            polls = obs['alt_owner_loads']
            self.assertEqual([p[1:] for p in polls], [[4, 4]]*3 + [[4, 0xfe]])
            store = obs['busy_store_hooks'][-1]
            self.assertLess(polls[2][0], store)
            self.assertLess(store, obs['synthetic_release_hook'])
            self.assertLess(obs['synthetic_release_hook'], polls[3][0])
            self.assertGreaterEqual(polls[3][0] - store, 100)
        self.assertEqual([name for name, row in self.cases.items()
                          if any(e[0] == s.STIMULUS for e in row['common']['tape'])], ['alt-release-wrap'])

    def test_budget_held_is_not_a_return_or_transfer(self):
        h = self.cases['alt-held']
        c = h['common']
        self.assertIsNone(c['ret'])
        self.assertEqual((c['alt_cursor'], c['primary_cursor'], c['stage_cursor']), (2047, 511, 127))
        self.assertEqual(unpack('<4I', bytes.fromhex(c['alt_slot'])), (4, s.OLD_ID, (137 << 3) | 4, 0xa5a5a5a5))
        self.assertEqual({e[1] for e in c['tape'] if e[0] == 'w'}, {s.ATTEMPT, s.ACCEPT, s.SOURCE, s.WAIT})
        self.assertEqual(c['sem'] + c['free_io'], [])
        self.assertTrue(all(row[0] in ('r', 'w', 'discard') for row in c['tape']))
        for image in ('selected', 'reader'):
            obs = h[image]
            n, polls = obs['busy_stores'], obs['alt_owner_loads']
            self.assertEqual(obs['budget'], s.HOLD_BUDGET)
            self.assertNotEqual(obs['pc'], s.r.STOP)
            self.assertIsNone(obs['synthetic_release_hook'])
            self.assertEqual(obs['fences'] + obs['detour'], [])
            self.assertGreaterEqual(n, 3)
            self.assertIn(len(polls), (n, n+1))
            self.assertTrue(all(p[1:] == [4, 4] for p in polls))
            self.assertEqual(obs['busy_counter'], (0xfffffffe+n) & 0xffffffff)

    def test_busy_primary_releases_before_count_and_native_free(self):
        case = self.cases['primary-busy']
        c = case['common']
        a, lock = s.r.PRIMARY+12*511, s.r.LOCKPAGE
        tape = c['tape']
        i = tape.index(['w', lock+0x1a0, 4, 0x40])
        self.assertEqual(tape[i:i+12], [
            ['w', lock+0x1a0, 4, 0x40], ['r', lock+0x20, 4, 0x10000],
            ['r', s.r.DATA+0x390a, 2, 511], ['r', a+10, 1, 0x9b],
            ['helper', 'release', s.RELEASE, s.SEM_CELL], ['w', lock+0x220, 4, 0],
            ['w', s.r.STATS+0x1000+0x1c, 4, 0], ['ret', 'enqueue', 1],
            ['call', 'free', [s.ID]], ['w', s.SOURCE_FREE, 4, 0], ['ret', 'free'],
            ['w', s.r.STATS+0x1000+0x20, 4, 0x62010000]])
        self.assertEqual(c['sem'][:3], [[op, 0, 32] for op in ('request', 'grant', 'release')])
        self.assertEqual([row[0] for row in c['sem'][3:]], ['request', 'grant', 'release'])
        self.assertIn(['w', s.r.FREE_IDS+2*0x3fff, 2, s.ID], c['free_io'])
        self.assertEqual((c['ret'], c['primary_cursor'], c['stage_cursor']), (0, 511, 127))
        self.assertEqual(bytes.fromhex(c['primary_slot']), pack('<IHHHBB', s.OLD_ID, 0xa55a, 137, 137, 0x9b, 0x5a))
        self.assertFalse(any(x[0] == 'w' and (a <= x[1] < a+12 or x[1] in (s.PRIMARY_OK, s.SEGMENTED_OK)) for x in tape))


if __name__ == '__main__':
    unittest.main()
