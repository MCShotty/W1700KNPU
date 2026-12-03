"""Portable regressions for the three positive-input radio-loader observations."""
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
HERE=ROOT/'research/checkpoints/2026-12-04-wm-stream'


class RamStream(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.e=json.loads((HERE/'EVIDENCE.json').read_bytes())

    def test_reset_provenance_and_package_ownership(self):
        d=self.e;runs=d['runs']
        self.assertEqual(d['predecessor'],sha256((HERE.parent/'2026-12-04-fwdl-retirement/EVIDENCE.json').read_bytes()).hexdigest())
        for key in ('frozen','wire'):
            self.assertEqual(len({r[key] for r in runs.values()}),1)
        self.assertEqual(len({r['result'] for r in runs.values()}),3)
        self.assertEqual(d['assets']['owners'],dict(WM='kmod-mt7996-firmware',WA='kmod-mt7996-firmware',
                                                    DSP='kmod-mt7996-firmware-common'))
        self.assertEqual(len(d['assets']['packages']),2)
        self.assertFalse(any(d[k] for k in ('board','full_fit','physical_dma','radio_running')))

    def test_full_payloads_and_register_wraps(self):
        chain=self.e['runs']['chain'];flow=self.e['runs']['flow']
        for r,n,wraps in ((flow,654,5),(chain,832,6)):
            self.assertEqual(r['retained_at_start'],10)
            self.assertEqual(r['producer_writes'],n)
            self.assertEqual(r['per_chunk_cleanup'],n)
            self.assertGreater(r['native_consumer_reads'],n)
            self.assertEqual(r['witness'],dict(initial=10,published=n,retired=10+n,retained=0,
                                               wraps=wraps,peak=11,physical_completion=False))
            self.assertEqual(r['producer_wrap_at_submission'],list(range(118,n+1,128)))
            self.assertEqual(r['first_slot_reuse'],dict(slot=0,released_at_submission=1,
                                                       reposted_at_submission=119,distinct_buffers=True))
            self.assertEqual(r['device_cursor_origin'],'modeled')
        for tag,size,count in [('WM',2665616,654),('DSP',192288,51),('WA',509872,127)]:
            f=chain['files'][tag]
            self.assertEqual(f['sha256'],self.e['assets']['files'][tag])
            self.assertEqual(sum(x['published'] for x in f['regions']),size)
            self.assertEqual(sum(x['chunks'] for x in f['regions']),count)
            self.assertTrue(all(x['rc']==0 and x['published']==x['expected'] for x in f['regions']))
            self.assertEqual(f['file_check'],0)
            self.assertEqual((f['controls'][-1]['cmd'],f['controls'][-1]['bytes']),(2,72))
        self.assertEqual(flow['files']['WM']['controls'],chain['files']['WM']['controls'])
        self.assertFalse(flow['files']['WM']['start_ack_supplied'] or flow['files']['WM']['released'])

    def test_backpressure_preserves_all_posted_entries(self):
        r=self.e['runs']['hold'];file=r['files']['WM'];w=r['witness']
        self.assertEqual((w['published'],w['retired'],w['retained'],r['native_consumer_reads']),(116,0,126,116))
        self.assertEqual([x['chunks'] for x in file['regions']],[34,8,74])
        self.assertEqual([x['rc'] for x in file['regions']],[0,0,-12])
        self.assertEqual((r['loader_error'],r['rejected']['region'],r['rejected']['chunk_one_based']),(-12,2,75))
        self.assertFalse(r['rejected']['mapped']);self.assertTrue(file['released']);self.assertIsNone(file['fw_start'])
        self.assertEqual(r['consumed_sha256'],sha256(b'').hexdigest())

    def test_ready_read_is_not_start_command_acceptance(self):
        runs=self.e['runs'];chain=runs['chain']
        self.assertIsNone(runs['flow']['ready']);self.assertIsNone(runs['hold']['ready'])
        self.assertEqual(list(chain['files']),['WM','DSP','WA'])
        self.assertTrue(all(v['start_ack_supplied'] and v['released'] for v in chain['files'].values()))
        self.assertEqual(chain['ready'],dict(mask=7,target=7,timeout_ms=1000,tick_ms=10,reads=[1],sleep_us=[10000,20000]))
        self.assertFalse(chain['physical_completion'] or chain['radio_running'])

    def test_reviewed_workers_and_compiled_layout(self):
        d=self.e;self.assertEqual(d['layout']['result'],'pass')
        self.assertEqual(d['layout']['assertions'],sha256((HERE/'wire_layout.c').read_bytes()).hexdigest())
        self.assertEqual(d['workers']['requests'],3)
        self.assertEqual(set(d['workers']['deliveries']),{'start','stream','plan'})
        for delivery in d['workers']['deliveries'].values():
            self.assertGreaterEqual(delivery['children'],1)
            self.assertEqual((delivery['baseline'],delivery['changed']),('pass','rejected'))
            for name,hashes in delivery['files'].items():
                review=((HERE/name).read_text().rstrip('\n')+'\n').encode()
                self.assertEqual(sha256(review).hexdigest(),hashes['reviewed'])


def load_tests(loader,suite,pattern):
    sys.path.insert(0,str(HERE))
    try:
        for f in sorted(HERE.glob('test_*.py')):
            spec=importlib.util.spec_from_file_location('wm_stream_'+f.stem,f)
            m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
            suite.addTests(loader.loadTestsFromModule(m))
    finally:sys.path.remove(str(HERE))
    return suite
