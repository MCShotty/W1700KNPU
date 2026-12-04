"""Integration tests: W23_PARENT must point to the real, pinned W22 CODE."""
from dataclasses import replace
import unittest

import w22_ledger as ledger
import w22_oracle as w


def select(trace, kind):
    return [e for e in trace.events if e.kind == kind]


def writes(trace, address):
    return [e for e in select(trace, 'write') if e.words[0] == address]


def publishes(trace):
    return [(e.words[0], e.words[2], e.words[3], e.words[4]) for e in select(trace, 'publish-enter')]


class Transactions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Missing or wrong bytes are errors, not skips and not synthetic-code fallback.
        cls.image = w.load_code()
        cls.cases = w.cases()
        cls.cache = {}

    def capture(self, name, helpers):
        key = (name, helpers)
        if key not in self.cache:
            self.cache[key] = ledger.verify(w.run(self.image, self.cases[name], helpers))
        return self.cache[key]

    def test_whole_file_pin(self):
        self.assertEqual(self.image.digest, w.PIN)
        corrupted = bytearray(self.image.data)
        corrupted[-1] ^= 1
        with self.assertRaisesRegex(ValueError, 'pinned full W22 CODE'):
            w.Code(bytes(corrupted))

    def test_one_seven_eight_nine_on_each_rx_ring(self):
        for helpers in ('native', 'fixed'):
            for r in (0, 1):
                for n in (1, 7, 8, 9):
                    with self.subTest(helpers=helpers, ring=r, n=n):
                        t = self.capture(f'r{r}-{n}', helpers)
                        c, cap = t.case, w.TX_N[t.case.band]
                        groups = {1: [(w.TAIL_SITE, 1)], 7: [(w.TAIL_SITE, 7)],
                                  8: [(w.EIGHT_SITE, 8)], 9: [(w.EIGHT_SITE, 8), (w.TAIL_SITE, 1)]}[n]
                        total, expected = 0, []
                        for site, count in groups:
                            total += count
                            expected.append((site, c.band, count, (c.tx_start + total) % cap))
                        self.assertEqual(publishes(t), expected)
                        self.assertEqual(t.result, 1)
                        self.assertEqual(t.read(w.CURSOR + 4*r), (c.rx_start+n) % 1024)
                        self.assertEqual(t.read(w.RX_PUB + 16*r), (c.rx_start+n-1) % 1024)
                        self.assertEqual(len(writes(t, w.STAT[r]+0x104)), n)
                        self.assertEqual(len(select(t, 'pop-return')), n)
                        self.assertEqual(len(select(t, 'handoff-return')), n)
                        first = select(t, 'handoff-enter')[0].words
                        self.assertEqual(first[4], r*1024+c.rx_start)  # original source ID, not the popped ID
                        self.assertNotEqual(first[4], select(t, 'pop-return')[0].words[1])
                        if n == 1:
                            self.assertEqual(writes(t, w.RX_PUB+16*r)[0].pc, 0x84009f8c)
                            self.assertEqual(t.read(w.TX_NEXT[c.band], 2), 0)
                        if n == 7:
                            self.assertNotEqual(c.ring, c.band)
                            self.assertEqual(t.read(w.BAND_OUT, 1), c.band)
                        if n == 9:
                            self.assertEqual([e.words[2] for e in writes(t, w.RX_PUB+16*r)], [1023, 0])

    def test_cap_not_descriptor_or_id_exhaustion(self):
        for helpers in ('native', 'fixed'):
            for name, n in (('r0-127', 127), ('r1-128', 128), ('r1-cap129', 128), ('r1-cap-u32', 128)):
                with self.subTest(helpers=helpers, name=name):
                    t = self.capture(name, helpers)
                    c = t.case
                    cur = (c.rx_start + n) % w.RX_N
                    self.assertEqual(t.read(w.CURSOR+4*c.ring), cur)
                    self.assertEqual(t.read(w.RX[c.ring] + 32*cur + 4), 0x80000000 | w.fields(n)[0])
                    self.assertEqual(t.read(w.ID_COUNT), w.POP_COUNT0 + n)
                    self.assertEqual(t.read(w.ID_RD, 2), (w.id_start(c)+n) % w.ID_N)
                    self.assertEqual(len([e for e in select(t, 'read') if e.pc == 0x84009e2e]), n)
                    expected = [(w.EIGHT_SITE, 8)] * (n//8) + ([(w.TAIL_SITE, n % 8)] if n % 8 else [])
                    self.assertEqual([(site, count) for site, _, count, _ in publishes(t)], expected)

    def test_no_descriptor_and_end_after_partial_prefix(self):
        for helpers in ('native', 'fixed'):
            for r in (0, 1):
                t = self.capture(f'r{r}-none', helpers)
                self.assertEqual(t.result, 0)
                self.assertFalse(select(t, 'pop-enter'))
                self.assertFalse(writes(t, w.STAT[r]+0x104))
                self.assertFalse(writes(t, w.RX_PUB+16*r))
                self.assertEqual([e.words[2] for e in writes(t, w.CURSOR+4*r)], [t.case.rx_start])
            t = self.capture('short-input', helpers)
            owner = [e.words[2] for e in select(t, 'read') if e.pc == 0x84009e2e]
            self.assertEqual(len(owner), 4)
            self.assertEqual(owner[-1], w.BLOCK)
            self.assertEqual(publishes(t), [(w.TAIL_SITE, 0, 3, 509)])

    def test_empty_original_pop_rearms_without_replacement(self):
        for helpers in ('native', 'fixed'):
            for r in (0, 1):
                t = self.capture(f'r{r}-empty', helpers)
                desc = w.RX[r] + 32*1023
                self.assertEqual([e.words for e in select(t, 'pop-return')], [(w.POP_RETS[1], w.U32)])
                self.assertEqual(t.read(desc+8), w.POOL + (r*1024+1023)*w.BLOCK)
                self.assertEqual(t.read(desc+4), w.BLOCK)
                self.assertFalse(writes(t, desc+8))
                self.assertFalse(select(t, 'handoff-enter'))
                self.assertFalse(publishes(t))
                self.assertEqual(t.read(w.ID_RD, 2), w.id_start(t.case))
                self.assertEqual(t.read(w.ID_COUNT), w.POP_COUNT0)
                self.assertEqual(t.read(w.STAT[2]+0x54), w.POP_EMPTY0+1)
                self.assertEqual(t.read(w.STAT[r]+0x54), w.RX_MISS0[r]+1)
                self.assertEqual(t.read(w.MISS), w.MISS0+1)
                self.assertEqual((t.result, t.read(w.CURSOR+4*r)), (1, 0))
            for name, count, site, successful, rx_stores in (
                ('empty-on-four', 4, w.TAIL_SITE, 3, 1),
                ('empty-on-eight', 8, w.EIGHT_SITE, 7, 1),
                ('empty-on-nine', 9, w.EIGHT_SITE, 8, 2),
            ):
                t = self.capture(name, helpers)
                self.assertEqual(len(select(t, 'pop-return')), count)
                self.assertEqual(len(writes(t, w.RX_PUB+16*t.case.ring)), rx_stores)
                self.assertEqual([(p[0], p[2]) for p in publishes(t)], [(site, successful)])

    def test_legal_all_busy_stops_at_the_next_handoff(self):
        for helpers in ('native', 'fixed'):
            for name, prior in (('all-busy-first', 0), ('all-busy-after-nine', 9)):
                with self.subTest(helpers=helpers, name=name):
                    t = self.capture(name, helpers)
                    c = t.case
                    self.assertEqual((t.stop, t.pc, t.ra, t.result),
                                     ('pending-next-handoff', w.HANDOFF, w.FWD_SITE+4, None))
                    self.assertEqual(len(select(t, 'handoff-return')), prior)
                    self.assertEqual(len(select(t, 'pop-return')), prior+1)
                    self.assertEqual(t.read(w.STAT[c.ring]+0x104), w.CREDIT0[c.ring]+prior+1)
                    self.assertEqual(t.events[-1].kind, 'pending')
                    self.assertEqual(t.events[-1].words, ((c.rx_start+prior) % 1024, c.rx_start))
                    self.assertFalse(writes(t, w.CURSOR+4*c.ring))
                    self.assertEqual(t.read(w.CURSOR+4*c.ring), c.rx_start)
                    self.assertEqual([p[0] for p in publishes(t)], [w.EIGHT_SITE] if prior else [])
                    for b, cap in enumerate(w.TX_N):
                        spare = t.read(w.TX_NEXT[b], 2)
                        statuses = [t.read(w.TX[b]+16*j+4) for j in range(cap)]
                        self.assertEqual(statuses.count(w.TX_OUTSTANDING), cap-1)
                        self.assertEqual(statuses[spare], w.TX_FREE)
                        self.assertEqual(statuses[(spare+1) % cap], w.TX_OUTSTANDING)
                    if prior:
                        self.assertEqual((t.read(w.RX_PUB), t.read(w.CTRL[0]+8), t.read(w.TX_NEXT[0], 2)),
                                         (1023, 5, 6))  # group of eight published, ninth has no tail publish

    def test_fixed_contract_is_separate_from_native_cpu_effects(self):
        helpers = {'native-handoff', 'native-publish', 'fixed-handoff', 'fixed-publish'}
        for name in self.cases:
            with self.subTest(name=name):
                a, b = self.capture(name, 'native'), self.capture(name, 'fixed')
                self.assertEqual(a.memory, b.memory)
                self.assertEqual(tuple(e for e in a.events if e.origin not in helpers),
                                 tuple(e for e in b.events if e.origin not in helpers))
        a, b = self.capture('r0-9', 'native'), self.capture('r0-9', 'fixed')
        self.assertEqual(select(a, 'handoff-return')[0].origin, 'native-handoff')
        self.assertEqual(select(b, 'handoff-return')[0].origin, 'fixed-handoff')
        self.assertTrue(all(e.origin == 'original-pop' for e in select(b, 'pop-return')))

    def test_ledger_rejects_wrong_provenance_and_fake_return(self):
        t = self.capture('r0-1', 'native')
        i = next(j for j, e in enumerate(t.events) if e.pc == 0x84009e66)
        events = t.events[:i] + (replace(t.events[i], origin='fixed-handoff'),) + t.events[i+1:]
        with self.assertRaisesRegex(AssertionError, 'event'):
            ledger.verify(replace(t, events=events))
        t = self.capture('all-busy-after-nine', 'native')
        with self.assertRaisesRegex(AssertionError, 'terminal mismatch'):
            ledger.verify(replace(t, stop='returned', result=1))


if __name__ == '__main__':
    unittest.main()
