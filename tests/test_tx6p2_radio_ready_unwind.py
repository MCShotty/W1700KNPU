"""Portable offline receipt checks; synthetic vectors are not device inputs."""
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import unittest

CHECK = Path(__file__).resolve().parents[1] / 'research/checkpoints'
AREA = CHECK / '2026-12-04-radio-ready-unwind'
SOURCE = AREA / 'witness.py'
spec = importlib.util.spec_from_file_location('ready_poll_witness', SOURCE)
witness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(witness)


def verify(events, timeout=25, tick=10, mask=10, target=2):
    return witness.verify_poll(events, timeout_ms=timeout, tick_ms=tick, mask=mask, target=target)


MISS = ['read', 8]
MATCH = ['read', 2]
SLEEP = ['sleep', [10000, 20000, 2]]
END = ['poll_return', 0]
OK = ['poll_return', 1]


class ReadyPollWitness(unittest.TestCase):
    def test_zero_and_subtick(self):
        for timeout in (0, 9):
            self.assertEqual(verify([MATCH, OK], timeout), dict(reads=1, sleeps=0, success=True))
            self.assertEqual(verify([MISS, SLEEP, END], timeout), dict(reads=1, sleeps=1, success=False))

    def test_nonmultiple_timeout_and_last_chance(self):
        self.assertEqual(verify([MISS, SLEEP]*3+[END]), dict(reads=3, sleeps=3, success=False))
        self.assertEqual(verify([MISS, SLEEP]*2+[MATCH, OK]), dict(reads=3, sleeps=2, success=True))

    def test_observed_budget(self):
        self.assertEqual(verify([['read', 1], SLEEP]*101+[END], 1000, mask=7, target=7),
                         dict(reads=101, sleeps=101, success=False))

    def test_other_tick_and_zero_mask(self):
        self.assertEqual(verify([MISS, ['sleep', [3000, 6000, 2]], MATCH, OK], 8, 3)['sleeps'], 1)
        self.assertTrue(verify([['read', 0], OK], mask=0, target=0)['success'])

    def test_reject_missing_extra_and_misordered_events(self):
        for seq in ([], [MATCH], [MISS, END], [MISS, SLEEP, END], [MATCH, SLEEP, OK], [MATCH, END],
                    [MATCH, OK, END], [MISS, SLEEP]*3, [MISS, SLEEP]*4+[END], [SLEEP, MISS, END],
                    [['unknown', 2], OK], [['read', 2, 3], OK], [None, OK], [MATCH, ['poll_return', 2]]):
            with self.subTest(seq=seq), self.assertRaises(ValueError):
                verify(seq)

    def test_reject_invalid_values_not_just_inequality(self):
        for read in (True, 2.0, 6, -1, 1 << 32):
            with self.subTest(read=read), self.assertRaises(ValueError):
                verify([['read', read], OK])
        for result in (True, 1.0, '1'):
            with self.subTest(result=result), self.assertRaises(ValueError):
                verify([MATCH, ['poll_return', result]])
        for delay in ([10001, 20000, 2], [10000, 20001, 2], [10000, 20000, 1], [10000.0, 20000, 2], [], None):
            with self.subTest(delay=delay), self.assertRaises(ValueError):
                verify([MISS, ['sleep', delay], END], 0)

    def test_reject_invalid_contracts_and_unbounded_records(self):
        for kwargs in ({'target': True}, {'mask': True}, {'timeout': False}, {'tick': True}, {'tick': 0},
                       {'timeout': -1}, {'target': 4}, {'mask': -1}, {'mask': 1 << 32}, {'timeout': 50000}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                verify([MATCH, OK], **kwargs)


class NativeUnwindReceipt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.e = json.loads((AREA/'EVIDENCE.json').read_bytes())
        cls.prior = (CHECK/'2026-12-04-wm-stream/EVIDENCE.json').read_bytes()
        cls.old = json.loads((CHECK/'2026-09-23-nonoc-merge/image.json').read_bytes())
        cls.boot = json.loads((CHECK/'2026-09-23-nonoc-flash/summary.json').read_bytes())

    def test_original_frozen_transfer_cohort(self):
        prior = json.loads(self.prior)
        self.assertEqual(sha256(self.prior).hexdigest(), self.e['predecessor'])
        self.assertEqual(prior['source_lock'], self.e['source_lock'])
        for name, run in self.e['runs'].items():
            p = prior['runs'][name]
            self.assertEqual((run['wire'], run['transfer_trace']), (p['wire'], p['trace']))
        self.assertNotEqual(self.e['runs']['chain']['result'], self.e['runs']['hold']['result'])

    def test_distinct_failures_preserve_cpu_and_dma_boundaries(self):
        for key, rc, pending in (('chain', -5, 0), ('hold', -12, 126)):
            r = self.e['runs'][key]
            self.assertEqual((r['mcu_error'], r['pci_error'], r['reprobe']), (rc, rc, -16))
            self.assertEqual((r['callbacks'], r['napi_removed'], r['irqs_freed'], r['pools_detached']), (28,11,3,12))
            self.assertEqual((r['close_return'], r['new_wire_calls']), (0,0))
            p = r['retained']
            self.assertEqual([p[k] for k in ('fw_slots', 'fw_entries', 'fw_leases')], [pending]*3)
            self.assertEqual((p['queue_count'], p['rx_buffers'], p['held'], p['rro_open']), (16,7670,True,False))
        self.assertEqual(self.e['runs']['chain']['poll'], dict(reads=101,sleeps=101,success=False))
        self.assertIsNone(self.e['runs']['hold']['poll'])
        self.assertFalse(any(self.e[k] for k in ('current_fit', 'current_board', 'physical_drain')))

    def test_old_flashed_rootfs_matches_each_generic_file(self):
        h, assets = self.e['historical'], json.loads(self.prior)['assets']['files']
        self.assertEqual(self.boot['image_sha256'], self.old['sha256'])
        self.assertTrue(self.boot['fit_readback_matches'])
        self.assertEqual(h['fit'], self.old['sha256'])
        self.assertEqual(h['rootfs'], next(c['sha256'] for c in self.old['components'] if c['name']=='rootfs-1'))
        self.assertEqual(len(h['files']), 4)
        for name, row in h['files'].items():
            self.assertEqual(row['sha256'], self.old['wifi_firmware_sha256'][name])
        for tag, pin in assets.items():
            self.assertEqual(h['files']['mt7996_'+tag.lower()+'.bin']['sha256'], pin)
        self.assertFalse(h['other_packaged_variants'])

    def test_old_hardware_inference_is_not_a_current_measurement(self):
        h = self.e['historical']
        for name in ('mt7996e','mt76'):
            self.assertEqual(h[name], self.boot['installed_module_sha256'][name+'.ko'])
        self.assertEqual((h['kernel'], h['revision']), (self.boot['kernel'], self.boot['revision']))
        self.assertEqual(h['same_boot_markers'], ['WM','DSP','WA'])
        self.assertTrue(h['binary']['success_edges_individually_required'] and h['hardware_ready_inferred'])
        self.assertFalse(any(h[k] for k in ('direct_ready_register_capture', 'runtime_radio_file_hashes_measured',
                                           'tx6p2_hardware', 'client_traffic')))
