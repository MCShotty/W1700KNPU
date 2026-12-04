"""Require real pinned CODE for raw tests; do not turn absent artifacts into passes."""
from dataclasses import replace
import unittest

import full_writer_compare as f


class DecoderAndPinTests(unittest.TestCase):
    def test_compressed_and_unsigned_load_destinations(self):
        self.assertEqual(f.load_op(0x415c), (15, 10, 4, 4))  # c.lw a5,4(a0)
        self.assertEqual(f.load_op(0x54fe), (9, 2, 252, 4))   # c.lwsp s1,252(sp)
        lhu = (0xff6 << 20) | (9 << 15) | (5 << 12) | (13 << 7) | 3
        self.assertEqual(f.load_op(lhu), (13, 9, -10, 2))
        self.assertIsNone(f.load_op(0x8082))  # ret is not a read

    def test_unpinned_code_is_rejected(self):
        with self.assertRaisesRegex(f.CheckError, 'whole CODE SHA-256 mismatch'):
            f.Image('W23_PARENT', bytes(4096))


class PinnedFullComparisonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.native = f.load_image('W23_PARENT')
        cls.full = f.load_image('W23_FULL')

    def paired(self, name):
        return f.compare(name, self.native, self.full)

    def completed(self, runs):
        for obs in runs:
            self.assertEqual((obs.stop_pc, obs.return_a0, obs.frontier), (f.END, 1, None))
            expected_entry = f.C_WRITER if obs.role == 'W23_FULL' else f.NATIVE
            writers = [e for e in obs.edges if e.label == 'writer']
            self.assertTrue(writers)
            for e in writers:
                self.assertTrue(e.entered)
                self.assertEqual((e.site, e.entry, e.link, e.returned), (f.WRITER_SITE, expected_entry, 0x84009eba, 0))
                self.assertEqual(e.restored, e.saved)
                self.assertTrue(e.entry <= e.ret_pc < e.limit)
                d = f.report_writer(obs, e)
                [(store_pc, store_value)] = d['owner_stores_pc_value']
                [(load_pc, loaded_value)] = d['readbacks_pc_value']
                self.assertNotEqual(store_pc, load_pc)
                self.assertEqual((store_value, loaded_value), (f.QUEUED, f.QUEUED))

    def test_full_requires_the_pinned_elf(self):
        self.assertEqual(f.sha(self.full.elf), f.ELF_PIN)
        self.assertEqual(f.jal_target(f.WRITER_SITE, self.full.word(f.WRITER_SITE, 4)), f.C_WRITER)
        altered = self.full.elf[:-1] + bytes([self.full.elf[-1] ^ 1])
        with self.assertRaisesRegex(f.CheckError, 'W23_FULL_ELF: whole SHA-256 mismatch'):
            f.Image('W23_FULL', self.full.code, altered)

    def test_normal_cross_bands_with_varied_fields(self):
        fields, flags, bands = set(), set(), set()
        for name in ('band0-normal', 'band1-normal'):
            with self.subTest(scene=name):
                runs = self.paired(name)
                self.completed(runs)
                for e in runs[1].edges:
                    if e.label == 'writer':
                        d = f.report_writer(runs[1], e)
                        fields.add(d['field11'])
                        flags.add(d['top_flag'])
                        bands.add(d['band'])
        self.assertTrue({0, 0x42, 0x7ff} <= fields)
        self.assertEqual(flags, {0, 1})
        self.assertEqual(bands, {0, 1})

    def test_wrap_and_both_real_publisher_sites(self):
        for name, sites in (('band0-wrap-batch', [f.BATCH, f.TAIL]), ('band1-wrap', [f.TAIL])):
            with self.subTest(scene=name):
                s = f.SCENES[name]
                runs = self.paired(name)
                self.completed(runs)
                for obs in runs:
                    slots = [f.report_writer(obs, e)['slot'] for e in obs.edges if e.label == 'writer']
                    self.assertEqual(slots, [(s.slot + k) % f.LIMITS[s.band] for k in range(s.packets)])
                    self.assertIn(0, slots)
                    self.assertEqual([e.site for e in obs.edges if e.label == 'publish'], sites)

    def test_current_offer_reexecutes_the_metadata_loads(self):
        runs = self.paired('current-offer')
        self.completed(runs)
        for obs in runs:
            edge = next(e for e in obs.edges if e.label == 'writer')
            request = edge.args[3]
            self.assertEqual(obs.countdown, 10000)
            for a in (request, request + 8):
                self.assertEqual(sum(e[:4] == ('writer', 'r', a, 4) for e in obs.ordered), 2)
            self.assertEqual(sum(e[:2] == ('model', 'offer') for e in obs.ordered), 1)

    def test_lookahead_offer_and_unoffered_frontier(self):
        complete = self.paired('lookahead-offer')
        pending = self.paired('lookahead-pending')
        self.completed(complete)
        s = f.SCENES['lookahead-pending']
        addr = s.withheld()
        grant = ('model', 'offer', addr, 4, f.AVAIL)
        for a, b in zip(complete, pending):
            before_grant = a.ordered.index(grant)
            self.assertEqual(b.ordered[:-1], a.ordered[:before_grant])
            self.assertEqual(b.ordered[-1], ('frontier', 'next', addr, 4))
            self.assertEqual(b.countdown, 10000)
            self.assertIsNone(b.return_a0)
            self.assertEqual([e.label for e in b.edges], ['pop', 'writer'])
            writer = f.report_writer(b, b.edges[-1])
            self.assertIsNone(writer['ret_pc'])
            self.assertEqual(writer['owner_stores_pc_value'], [])
            self.assertEqual(f.state_word(b.state, addr, 4), f.QUEUED)
            self.assertEqual(f.state_word(b.state, f.CUR[s.band], 2), s.slot)
            self.assertEqual(f.state_word(b.state, f.RX_CUR + 4 * s.rx, 4), s.head)
            self.assertEqual(f.state_word(b.state, s.incoming(0)[0] + 4, 4), f.REARM)

    def test_issued_store_does_not_count_as_readback(self):
        s = f.SCENES['readback-frontier']
        for obs in self.paired('readback-frontier'):
            self.assertIsNone(obs.return_a0)
            self.assertEqual([e.label for e in obs.edges], ['pop', 'writer'])
            d = f.report_writer(obs, obs.edges[-1])
            owner = d['descriptor'] + 4
            self.assertEqual(obs.frontier, ('readback', owner, 4))
            self.assertEqual(len(d['owner_stores_pc_value']), 1)
            self.assertEqual(d['readbacks_pc_value'], [])
            self.assertIsNone(d['a0_at_link'])
            self.assertEqual(f.state_word(obs.state, owner, 4), f.QUEUED)
            self.assertEqual(f.state_word(obs.state, f.CUR[s.band], 2), s.slot)

    def test_oracle_rejects_an_extra_external_read(self):
        # Mutate only a copy of the observed Python transcript, never guest data.
        name = 'band0-normal'
        obs = self.paired(name)[1]
        edge = next(e for e in obs.edges if e.label == 'writer')
        extra = ((edge.entry, ('writer', 'r', f.PORT[0] + 12, 4, 77)),)
        events = obs.events[:edge.first] + extra + obs.events[edge.first:]
        with self.assertRaisesRegex(f.CheckError, 'observed .* expected'):
            f.verify(name, replace(obs, events=events))


class PinnedNativeRegressionTests(unittest.TestCase):
    def test_tx7_and_w22_are_separately_mapped_and_executed(self):
        tx7, w22 = f.load_image('W23_TX7'), f.load_image('W23_PARENT')
        self.assertNotEqual(tx7.digest, w22.digest)
        for name in f.SCENES:
            with self.subTest(scene=name):
                for obs in f.compare(name, tx7, w22):
                    writers = [e for e in obs.edges if e.label == 'writer']
                    self.assertTrue(writers and all(e.entered and e.entry == f.NATIVE for e in writers))
                    self.assertEqual(obs.return_a0, 1 if obs.frontier is None else None)


if __name__ == '__main__':
    unittest.main()
