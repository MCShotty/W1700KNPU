"""Controls for the independent auditor; no firmware, private logs or guest needed."""
from copy import deepcopy
from hashlib import sha256
import unittest

from collect import check_events, check_release
from crosscheck import check_region
from qual_radio import qualify_runs
from test_qual_radio import fixture
from wm_input import demand


def sample():
    data = b'abcdef'
    h = lambda b: sha256(b).hexdigest()
    ref = dict(target=64, bytes=6, sha256=h(data), lengths=[4, 2], hashes=[h(data[:4]), h(data[4:])])
    region = dict(target=64, bytes=6, sha256=h(data),
                  chunks=[dict(length=n, sha256=d) for n, d in zip(ref['lengths'], ref['hashes'])])
    return region, ref


class ReviewControls(unittest.TestCase):
    def test_raw_queue_reserve_and_per_region_rounding(self):
        for entries in range(3, 140):
            for pending in (0, entries - 3, entries - 2):
                queued=pending
                while queued + 1 < entries - 1:
                    queued+=1
                r=demand([1, (entries + 2) * 4096], entries, pending)
                self.assertEqual(r['total_chunks'],entries+3)
                accepted=queued-pending
                self.assertEqual(r['first_without_space'],
                                 dict(region_index=1,chunk_one_based=accepted) if accepted
                                 else dict(region_index=0,chunk_one_based=1))
        self.assertIsNone(demand([1,4096],4,0)['first_without_space'])

    def test_unobserved_consumer_cannot_move(self):
        rows = fixture()
        for name in ('patch-release', 'patch-release-denied'):
            rows[name]['transfer']['fwdl_consumer_idx'] = 10
        with self.assertRaises(ValueError):
            qualify_runs(rows)

    def test_matching_wrong_receipts_are_not_a_source_oracle(self):
        region, ref = sample()
        check_region(region, ref)
        for change in ('aggregate', 'chunk', 'order', 'target'):
            bad = deepcopy(region)
            if change == 'aggregate':
                bad['sha256'] = '1' * 64
            elif change == 'chunk':
                bad['chunks'][1]['sha256'] = '2' * 64
            elif change == 'order':
                bad['chunks'].reverse()
            else:
                bad['target'] += 1
            with self.subTest(change=change), self.assertRaises(ValueError):
                check_region(bad, ref)

    def test_ingress_and_native_event_must_agree(self):
        poll = dict(length=44, seq=2, status=2, event_id=4)
        events = [dict(kind='rx', len=44, seq=2, status=2)]
        check_events([poll], events)
        for field in ('length', 'seq', 'status', 'event_id'):
            with self.subTest(field=field), self.assertRaises(ValueError):
                check_events([{**poll, field: 3}], events)

    def test_same_callback_counts_in_wrong_order_are_rejected(self):
        region, ref = sample()
        native = (['__mt76_mcu_send_firmware'] + ['mt76_dma_tx_queue_skb_raw'] * 10 +
                  ['mt76_connac_mcu_start_patch', 'mt76_connac_mcu_patch_sem_ctrl',
                   'release_firmware', 'request_firmware:WM'])
        rx = []
        for i, (eid, seq, status) in enumerate(((4, 1, 2), (1, 2, 0), (1, 13, 0), (4, 14, 3))):
            rx.append(dict(index=i, length=44, event_id=eid, seq=seq, status=status,
                           page=10 + i, replacement=20 + i, kernel_syncs=1,
                           trace=['mt76_dma_rx_poll', 'mt7996_rx_check', 'mt7996_queue_rx_skb',
                                  'mt7996_mcu_rx_event', 'mt76_mcu_rx_event']))
        t = dict(profile='patch-release', region=region, native=native, rx=rx, boundary='wm-file-request')
        check_release(t, 'patch-release', rx[:1], ref)
        native[-1], native[-2] = native[-2], native[-1]
        with self.assertRaises(ValueError):
            check_release(t, 'patch-release', rx[:1], ref)
