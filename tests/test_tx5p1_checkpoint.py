import json
from pathlib import Path
import unittest


EVIDENCE = Path(__file__).resolve().parents[1] / 'research/checkpoints/2026-12-03-tx5-cold-inflight'


class Tx5p1Checkpoint(unittest.TestCase):
    def test_cold_prefix_and_duplicate_close(self):
        row = json.loads((EVIDENCE / 'COLD.json').read_bytes())
        self.assertFalse(row['inserted_broker_snapshot'] or row['hardware'])
        self.assertEqual((row['parked'], row['through'], len(row['wire_prefix'])), ([1] * 8, 26, 21))
        self.assertEqual([r['op'] for r in row['rro']], [1, 2, 2, 2, 3])
        self.assertEqual(row['rro'][-1]['counts'], [1, 2, 24576, 24576])
        for case, errno in zip(row['close_cases'], [0, -5], strict=True):
            self.assertEqual((case['deliveries'], case['returns'], case['wire_sequence']), (1, [errno] * 2, 27))
            self.assertEqual((case['retained_extents'], case['cpu_joined'], case['drains']), (3, 0, [0] * 5))

    def test_same_backing_transfer(self):
        rows = json.loads((EVIDENCE / 'INFLIGHT.json').read_bytes())
        self.assertCountEqual([(r['entry'], r['transport']) for r in rows],
                              [(e, t) for e in ('attached-close', 'unregister') for t in ('normal', 'reply-lost')])
        for row in rows:
            detached = row['entry'] == 'unregister'
            d = row['device']
            self.assertTrue(row['real_linux_posted_pages'] and row['cold_broker_restored'])
            self.assertFalse(row['hardware'])
            self.assertEqual((d['opcode'], d['status_reads'], d['transfer'][-1]), ('33755500', [0, 8], 24))
            self.assertEqual((row['doorbells'], row['mmio_reads_after_doorbell']), (1, int(row['transport'] == 'normal')))
            obs = d['observations']
            self.assertEqual([o['payload_visible'] for o in obs], [False, False, True, True])
            self.assertEqual([o['descriptor_ready'] for o in obs], [False, False, False, True])
            self.assertEqual([o['linux_poll'] for o in obs], [0, None, None, None] if detached else [0, 0, 0, None])
            self.assertEqual(row['token_still_owned'], detached)
            self.assertEqual(row['unmaps'], [] if detached else [[0x02880080, 4096]])

    def test_native_upgrade(self):
        pkg = json.loads((EVIDENCE / 'PACKAGE.json').read_bytes())
        a, b = pkg['native'], pkg['solver']
        self.assertEqual(a['archive_sha256'], b['upgrade_archive'])
        self.assertEqual(a['extracted']['w1700k-npu-pair.json'], b['upgraded_manifest'])
        self.assertEqual(b['before'], b['collision'])
        self.assertNotEqual(b['original_archive'], b['equal_version_archive'])
        self.assertTrue(b['normal_upgrade_selected'] and a['missing_data_refused'])
