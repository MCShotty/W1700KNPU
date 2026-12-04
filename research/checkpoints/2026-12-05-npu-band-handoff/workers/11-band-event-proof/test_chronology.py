from __future__ import annotations

import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest

from chronology import InvalidTrace, Report, check, parse_trace
from fixtures import FIXTURES, JSONObject, batch, idle, refused, wrap0, wrap1


def proof(doc: JSONObject) -> Report:
    return check(parse_trace(doc))


def at(doc: JSONObject, pc: int, occurrence: int = 0) -> int:
    return [i for i, row in enumerate(doc['events'])
            if row.get('pc') == 0x84000000 + pc][occurrence]


def row(doc: JSONObject, pc: int, occurrence: int = 0) -> JSONObject:
    return doc['events'][at(doc, pc, occurrence)]


def resequence(doc: JSONObject) -> None:
    for i, event in enumerate(doc['events']):
        event['seq'] = i


def band_indices(entries):
    return [(e.band, e.index) for e in entries]


def ring_indices(entries):
    return [(e.ring, e.index) for e in entries]


class Observations(unittest.TestCase):
    def test_both_band_wraps(self):
        a = proof(wrap0())
        self.assertEqual((a.outcome, a.cpu, a.served_ring), ('returned', 2, 1))
        self.assertEqual((a.pop_cursor_stores, a.rx_rearm_stores, a.handoff_returns), (1, 1, 1))
        self.assertEqual((a.outgoing_ownership_stores, a.matching_owner_readbacks), (1, 1))
        self.assertEqual(band_indices(a.outgoing_progress), [(0, 0)])
        self.assertEqual(ring_indices(a.rx_publications), [(1, 1023)])
        self.assertEqual(band_indices(a.band_publications), [(0, 0)])
        self.assertLess(a.outgoing_progress[0].seq, a.rx_publications[0].seq)
        self.assertLess(a.rx_publications[0].seq, a.band_publications[0].seq)
        self.assertEqual((a.rx_software_cursor, a.cpu_return, a.peer_completion),
                         (0, 1, 'not-assessed'))

        b = proof(wrap1())
        self.assertEqual((b.outcome, b.served_ring), ('returned', 0))
        self.assertEqual(band_indices(b.outgoing_progress), [(1, 0)])
        self.assertEqual(ring_indices(b.rx_publications), [(0, 7)])
        self.assertEqual(band_indices(b.band_publications), [(1, 0)])
        self.assertEqual((b.rx_software_cursor, b.cpu_return), (8, 1))

    def test_mixed_batch_publishes_last_band_then_tail(self):
        r = proof(batch())
        self.assertEqual((r.cpu, r.served_ring, r.handoff_returns, r.message_irq_acks), (2, 0, 9, 1))
        self.assertEqual(band_indices(r.outgoing_progress),
                         [(0, 5), (1, 9), (1, 10), (0, 6), (0, 7), (0, 8),
                          (1, 11), (1, 12), (0, 9)])
        self.assertEqual(ring_indices(r.rx_publications), [(0, 1023), (0, 0)])
        self.assertEqual(band_indices(r.band_publications), [(1, 12), (0, 9)])
        self.assertLess(r.band_publications[0].seq, r.outgoing_progress[-1].seq)
        self.assertEqual((r.rx_software_cursor, r.cpu_return), (1, 1))

    def test_empty_and_consumed_sentinel_refuse_without_handoff(self):
        for occupied in (False, True):
            with self.subTest(occupied=occupied):
                r = proof(refused(occupied_ffff=occupied))
                self.assertEqual(r.outcome, 'returned')
                self.assertEqual(r.pop_cursor_stores, int(occupied))
                self.assertEqual((r.rx_rearm_stores, r.pop_refusals_rearmed), (1, 1))
                self.assertEqual((r.outgoing_ownership_stores, r.handoff_returns), (0, 0))
                self.assertEqual(r.outgoing_progress, ())
                self.assertEqual(r.band_publications, ())
                self.assertEqual(ring_indices(r.rx_publications), [(1, 2)])
                self.assertEqual((r.rx_software_cursor, r.cpu_return), (3, 1))

    def test_eighth_pop_empty_still_flushes_seven(self):
        r = proof(batch(eighth_empty=True))
        self.assertEqual((r.pop_cursor_stores, r.rx_rearm_stores, r.handoff_returns), (7, 8, 7))
        self.assertEqual(ring_indices(r.rx_publications), [(0, 1023)])
        self.assertEqual(band_indices(r.band_publications), [(1, 11)])
        self.assertEqual((r.rx_software_cursor, r.cpu_return), (0, 1))

    def test_idle_and_zero_budget_native_do_first_loop(self):
        r = proof(idle())
        self.assertEqual((r.rx_software_cursor, r.cpu_return), (8, 0))
        self.assertEqual((r.rx_publications, r.band_publications), ((), ()))
        doc = wrap1()  # After one success the next RX word is not eligible.
        row(doc, 0x9da4)['args'][1] = 0
        self.assertEqual(proof(doc).handoff_returns, 1)

    def test_busy_current_does_not_undo_input_rearm_or_become_retirement(self):
        r = proof(FIXTURES['current-busy']())
        self.assertEqual((r.outcome, r.frontier), ('blocked', 'tx-current'))
        self.assertEqual((r.pop_cursor_stores, r.rx_rearm_stores), (1, 1))
        self.assertEqual(r.outgoing_ownership_stores, 0)
        self.assertEqual((r.outgoing_progress, r.rx_publications, r.band_publications), ((), (), ()))
        self.assertIsNone(r.rx_software_cursor)
        self.assertIsNone(r.cpu_return)
        self.assertEqual((r.message_irq_acks, r.peer_completion), (1, 'not-assessed'))

    def test_busy_next_preserves_prior_batch_only(self):
        r = proof(FIXTURES['ninth-busy']())
        self.assertEqual((r.outcome, r.frontier), ('blocked', 'tx-next'))
        self.assertEqual((r.rx_rearm_stores, r.outgoing_ownership_stores, r.handoff_returns), (9, 8, 8))
        self.assertEqual(len(r.outgoing_progress), 8)
        self.assertEqual(ring_indices(r.rx_publications), [(0, 1023)])
        self.assertEqual(band_indices(r.band_publications), [(1, 12)])
        self.assertIsNone(r.rx_software_cursor)
        self.assertIsNone(r.cpu_return)

    def test_cut_after_owner_store_does_not_create_readback(self):
        r = proof(FIXTURES['before-readback']())
        self.assertEqual(r.outcome, 'prefix')
        self.assertIn('ownership readback', r.frontier or '')
        self.assertEqual((r.outgoing_ownership_stores, r.matching_owner_readbacks), (1, 0))
        self.assertEqual((r.outgoing_progress, r.rx_publications, r.band_publications), ((), (), ()))
        self.assertIsNone(r.cpu_return)
        self.assertEqual(r.message_irq_acks, 1)

    def test_stop_before_unsupported_retry_and_diagnostic(self):
        doc = wrap0()
        i = at(doc, 0xf3f0)
        doc['events'] = doc['events'][:i + 1]
        doc['events'][i]['value'] = 0x80000000
        doc['end'] = dict(kind='blocked', reason='tx-readback')
        r = proof(doc)
        self.assertEqual((r.outgoing_ownership_stores, r.matching_owner_readbacks), (1, 0))
        self.assertEqual((r.outgoing_progress, r.frontier), ((), 'tx-readback'))

        doc = idle()
        i = at(doc, 0x9fac)
        doc['events'] = doc['events'][:i + 1]
        doc['events'][i]['value'] = 1
        doc['end'] = dict(kind='blocked', reason='rx-diagnostic')
        self.assertEqual(proof(doc).frontier, 'rx-diagnostic')

    def test_each_proper_prefix_and_no_return_inferred_from_final_store(self):
        doc = batch()
        events = doc['events']
        for n in range(len(events)):
            with self.subTest(cut=n):
                r = proof(dict(doc, events=events[:n], end=dict(kind='prefix')))
                self.assertEqual(r.outcome, 'prefix')
                self.assertIsNotNone(r.frontier)
                self.assertIsNone(r.cpu_return)
                # Stores are reported when present, not filled in after the cut.
                self.assertEqual(r.outgoing_ownership_stores,
                                 sum(e.get('pc') == 0x8400f3ee for e in events[:n]))
        r = proof(dict(doc, events=events[:-1], end=dict(kind='prefix')))
        self.assertEqual(r.rx_software_cursor, 1)
        self.assertEqual(band_indices(r.band_publications), [(1, 12), (0, 9)])
        self.assertIsNone(r.cpu_return)


class Mutations(unittest.TestCase):
    def rejects(self, doc: JSONObject, message: str = '') -> None:
        with self.assertRaises(InvalidTrace, msg=message):
            proof(doc)

    def test_protocol_values_addresses_and_origins(self):
        for fixture, pc, change in (
            ('wrap0', 0x4c40, {'value': 0x140}),  # ring isn't origin CPU
            ('wrap0', 0x4cb0, {'address': 0x1ec03200}),
            ('wrap0', 0x4ca2, {'value': 16}),  # forgot configured wrap
            ('wrap0', 0x9e9e, {'value': 0x94001800}),  # repost old pointer
            ('wrap0', 0x9e9e, {'cpu': 258}),  # same encoded low byte, wrong origin
            ('wrap0', 0x9eaa, {'value': 0x80000800}),
            ('wrap0', 0xf286, {'value': 1}),
            ('wrap0', 0xf34e, {'address': 0x32002004}),  # forgot wrap on look-ahead
            ('wrap0', 0xf3ae, {'value': 0x00210559}),
            ('wrap0', 0xf3b6, {'value': 0x000b0184}),  # replacement ID in old-ID field
            ('wrap0', 0xf3ca, {'value': 0x07ff0008}),  # missed sentinel expansion
            ('wrap0', 0xf3da, {'value': 0x94005800}),  # replacement in old-pointer field
            ('wrap0', 0xf3de, {'value': 0xa5c7}),  # missed length mask
            ('wrap0', 0xf3e8, {'value': 0x3300ff80}),  # missed pointer mask
            ('wrap0', 0xf3ea, {'value': 1}),
            ('wrap0', 0xf3ee, {'value': 0x80000000}),
            ('wrap0', 0xf3f0, {'value': 0x80000000}),
            ('wrap0', 0xf3f0, {'value': 0x00000000}),
            ('wrap0', 0xf520, {'value': 512}),
            ('wrap0', 0xf520, {'width': 4, 'value': 0}),
            ('wrap0', 0xf1c4, {'value': 511}),  # stale producer progress
            ('wrap0', 0x9f8c, {'address': 0x1fb50908}),  # wrong served ring
            ('wrap0', 0x9f8c, {'address': 0x1fb5091c}),  # RX peer/DMA index, not CPU
            ('wrap0', 0x9f8c, {'value': 0}),  # last consumed, not next
            ('wrap0', 0xf1c8, {'address': 0x1d002008}),  # wrong band register
            ('wrap0', 0xf1c8, {'address': 0x1d00100c}),
            ('wrap0', 0x9ef4, {'value': 1023}),
            ('wrap1', 0xf514, {'address': 0x3e903978}),
            ('wrap1', 0x9da4, {'args': [0, 1]}),  # no next-head read at exhausted budget
            ('batch', 0x9f54, {'value': 1016}),
        ):
            with self.subTest(fixture=fixture, pc=hex(pc), change=change):
                doc = FIXTURES[fixture]()
                row(doc, pc).update(change)
                self.rejects(doc)

    def test_call_args_links_and_return_values(self):
        for fixture, pc, change in (
            ('wrap0', 0x4cb2, {'target': 0x84009eba}),
            ('occupied-ffff', 0x4cb2, {'a0': 0xffff}),  # must sign extend LH
            ('wrap0', 0x9eb6, {'target': 0x8400f1b4}),
            ('wrap0', 0x9eb6, {'args': [0x94005800, 0xa5c7, 11, 0x31017ff0, 0x3e93ffbb]}),
            ('wrap1', 0x9eb6, {'args': [0x9bfff000, 0x2123, 0xfffe, 0x310000f0, 0x3e93ffbb]}),
            ('wrap0', 0x9eb6, {'args': [0x94001800, 0x5c7, 3, 0x31017ff0, 0x3e93ffbb]}),
            ('wrap0', 0xf45e, {'target': 0x84009eb8}),
            ('wrap0', 0xf45e, {'a0': 0xffffffff}),
            ('wrap0', 0x9f9e, {'pc': 0x84009f58}),
            ('wrap0', 0x9f9e, {'args': [1, 1]}),
            ('wrap0', 0xf1ca, {'target': 0x84009f5c}),
            ('batch', 0x9f58, {'args': [0, 4]}),  # not one call per band or a per-band count
            ('eighth-empty', 0x9f58, {'args': [1, 8]}),
            ('idle', 0x9f12, {'a0': 1}),
        ):
            with self.subTest(fixture=fixture, pc=hex(pc), change=change):
                doc = FIXTURES[fixture]()
                row(doc, pc).update(change)
                self.rejects(doc)

    def test_observations_cannot_disappear_even_if_values_are_predictable(self):
        for pc in (0x9db2, 0x4c44, 0x4c9a, 0x9e80, 0x9e9e, 0xf28c, 0xf34e,
                   0xf3ae, 0xf3ee, 0xf3f0, 0xf520, 0xf45e, 0x9f8c, 0xf1c8, 0xf1ca, 0x9ef4, 0x9f12):
            with self.subTest(pc=hex(pc)):
                doc = wrap0()
                del doc['events'][at(doc, pc)]
                self.rejects(doc)

    def test_reorder_with_valid_timestamps(self):
        for fixture, first, second in (
            ('wrap0', 0x9e9e, 0x9eaa),
            ('wrap0', 0xf34e, 0xf3ae),
            ('wrap0', 0xf3ae, 0xf3b6),
            ('wrap0', 0xf3ea, 0xf3ee),
            ('wrap0', 0xf3f0, 0xf520),
            ('wrap0', 0xf45e, 0x9f8c),
            ('wrap0', 0x9f8c, 0x9f96),
            ('batch', 0x9f4c, 0x9f54),
            ('batch', 0x9f54, 0xf1e6),
            ('wrap0', 0xf1c8, 0x9ef4),
        ):
            with self.subTest(first=hex(first), second=hex(second)):
                doc = FIXTURES[fixture]()
                i, j = at(doc, first), at(doc, second)
                doc['events'][i], doc['events'][j] = doc['events'][j], doc['events'][i]
                resequence(doc)
                self.rejects(doc)

    def test_replayed_and_invented_events(self):
        doc = wrap0()
        doc['events'].insert(at(doc, 0x9f8c), dict(row(doc, 0xf3ee)))
        resequence(doc)
        self.rejects(doc, 'duplicate owner store')

        doc = batch()
        row(doc, 0x4c4a, 1)['value'] = 15  # head may not reset after its real advance
        self.rejects(doc)

        doc = refused()
        doc['events'].insert(at(doc, 0x4cc6), dict(row(wrap0(), 0x4c9a)))
        resequence(doc)
        self.rejects(doc, 'fabricated ID data on the empty branch')

        doc = wrap0()
        doc['events'].append(dict(row(doc, 0xf1c8)))
        resequence(doc)
        self.rejects(doc, 'extra CPU event after return')

    def test_end_markers_cannot_relax_checks(self):
        for name in ('current-busy', 'ninth-busy', 'before-readback'):
            with self.subTest(name=name):
                stopped = FIXTURES[name]()
                fake = dict(stopped, end=dict(kind='returned'))
                self.rejects(fake, 'relabeling the stop cannot imply return')
                fake = copy.deepcopy(stopped)
                fake['events'].extend([dict(row(wrap0(), pc)) for pc in (0xf520, 0x9f8c, 0xf1c8)])
                resequence(fake)
                self.rejects(fake, 'later stores cannot satisfy a stop')
        doc = wrap0()
        doc['end'] = dict(kind='blocked', reason='tx-next')
        self.rejects(doc, 'cannot label a return as blocked')
        doc = wrap0('tx-current')
        del doc['events'][at(doc, 0xf28c)]
        self.rejects(doc, 'no busy witness; this can only be an unknown prefix')
        doc = wrap0()
        doc['events'] = doc['events'][:at(doc, 0xf520) + 1]
        row(doc, 0xf520)['value'] = 511
        doc['end'] = dict(kind='prefix')
        self.rejects(doc, 'a bad observed store remains bad in a prefix')

    def test_ack_is_sideband_not_readback_publication_or_peer_completion(self):
        for pc in (0xf3f0, 0xf1c8):
            with self.subTest(pc=hex(pc)):
                doc = wrap0()
                i = at(doc, pc)
                # Even an ack from the service CPU at the right sequence point
                # cannot stand in for a word read or MMIO store.
                doc['events'][i] = dict(kind='message_irq_ack', seq=doc['events'][i]['seq'],
                                        cpu=2, irq=9)
                self.rejects(doc)
        doc = wrap0('before-readback')
        doc['events'][-1]['kind'] = 'peer_completion'
        self.rejects(doc)
        doc = wrap0('before-readback')
        doc['events'][-1]['completed'] = True
        self.rejects(doc)

    def test_schema_is_strict_and_does_not_sort(self):
        doc = wrap0()
        doc['events'][0]['seq'] = doc['events'][1]['seq']
        self.rejects(doc)
        doc = wrap0()
        doc['events'][1:3] = reversed(doc['events'][1:3])
        self.rejects(doc)
        for invalid in (True, -1, 2.0, '2', 1 << 32):
            with self.subTest(invalid=invalid):
                doc = wrap0()
                doc['context']['cpu'] = invalid
                self.rejects(doc)
        doc = wrap0()
        doc['context']['sp'] = '0x3e940000'
        self.assertEqual(proof(doc).cpu_return, 1)

    def test_cli_stdin_and_duplicate_key_rejection(self):
        command = [sys.executable, str(Path(__file__).with_name('chronology.py')), '-']
        p = subprocess.run(command, input=json.dumps(wrap0('tx-current')), text=True,
                           capture_output=True, check=False)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)['outcome'], 'blocked')
        p = subprocess.run(command, input='{"format":1,"format":2}', text=True,
                           capture_output=True, check=False)
        self.assertEqual(p.returncode, 1)
        self.assertIn('duplicate JSON key', p.stderr)


if __name__ == '__main__':
    unittest.main()
