"""Portable checks on the RX worker artifacts, independent of the retained native toolchain."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import unittest

ROOT=Path(__file__).resolve().parents[1]
D=ROOT/'research/checkpoints/2026-12-04-npu-api-workers'
INGRESS=D.with_name('2026-12-04-rx-staging-ingress')
W=D/'workers'
def get(p):return json.loads(p.read_bytes())
def sha(p):return sha256(p.read_bytes()).hexdigest()


class RxWorkerEvidence(unittest.TestCase):
    def test_selected_image_repeat_requires_builder_provenance(self):
        m=get(D/'SELECTED_MATRIX.json');previous=get(D.with_name('2026-12-04-tx7-joint-irq')/'REBUILT.json')
        self.assertEqual(m['raw'],previous['raw'])
        self.assertEqual((m['groups'],m['skips'],m['elfs']),(25,0,23))
        self.assertEqual(m['selected_lock'],sha(ROOT/'firmware/source-lock.json'))
        # The original 25-group receipt describes the December 4 verifier.
        # Keep that independent of its new CDM4-aware, 26-group successor.
        self.assertEqual(sha(D/'SELECTED_MATRIX.json'),
                         '1a28219caf83b91e7560c8738684fdc6e847283cc273a4b356ed7fef6f154a47')
        old=m['historical_comparison'];self.assertTrue(old['raw_equal']);self.assertFalse(old['manifest_equal'])
        self.assertEqual(old['changed_inputs'],['tools/npu_image.py'])
        self.assertNotEqual(old['old_image_tool'],old['selected_image_tool'])
        self.assertFalse(m['physical'] or m['production_changed'])

        repeat = get(D.with_name('2026-12-29-tx8-placement') / 'TX7_REPEAT.json')
        self.assertTrue(repeat['passed'] and repeat['repeat_build'])
        self.assertEqual((repeat['test_groups'], repeat['skipped'],
                          repeat['failures'], repeat['errors']), (26, 0, 0, 0))
        self.assertEqual(repeat['source_inputs'], {
            name: sha(ROOT / name) for name in ('tests/npu/test_npu_image.py', 'tools/npu_image.py')
        })
        self.assertEqual(len(repeat['pairs']), 2)
        for pair in repeat['pairs'].values():
            for name in ('CODE.bin', 'DATA.bin'):
                self.assertEqual(pair[name], m['raw'][name])

    def test_all_deliveries_and_failed_attempts_are_accounted_for(self):
        i=get(D/'WORKERS.json');self.assertEqual((i['endpoint'],i['model'],i['reasoning_effort']),
             ('https://api.openai.com/v1/responses','gpt-6.2-sol','max'))
        roles=i['roles'];self.assertEqual([e['role'][:2] for e in roles],[f'{n:02d}' for n in range(1,13)])
        self.assertEqual(sum(len(e['files']) for e in roles),35)
        self.assertEqual(sum(sum(a['incomplete_at_cap'] for a in e['attempts']) for e in roles),7)
        self.assertEqual(sum(sum(a['client_timeout'] for a in e['attempts']) for e in roles),1)
        for e in roles:
            with self.subTest(e['role']):
                self.assertEqual((e['attempts'][-1]['wave'],e['attempts'][-1]['status']),(e['selected_wave'],'submitted'))
                self.assertGreater(e['attempts'][-1]['confirmed_responses'],0)
                self.assertEqual(e['files'],{f.name:sha(f) for f in (W/e['role']).iterdir() if f.is_file()})
        self.assertFalse(i['installable'] or i['physical'])

    def test_worker_test_evidence_requires_every_role(self):
        r=get(D/'WORKER_TESTS.json')
        self.assertEqual(r['runner'],sha(D/'worker_tests.py'));self.assertEqual(r['roster'],sha(D/'WORKERS.json'))
        self.assertEqual(set(r['roles']),{x['role'] for x in get(D/'WORKERS.json')['roles']})
        self.assertTrue(all(v['passed'] is True for v in r['roles'].values()));self.assertFalse(r['hardware'])
        self.assertEqual((r['roles']['07-descriptor-writer']['unittests'],r['roles']['11-seven-fragment-linux']['unittests'],
                          r['roles']['12-loader-bundle']['unittests']),(7,5,6))

    def test_owner_and_radio_are_distinct_from_host_irq(self):
        b=get(D/'BINDINGS.json');o=get(INGRESS/'OWNER.json')
        self.assertEqual((b['owner_sha256'],b['wire_sha256']),(sha(INGRESS/'OWNER.json'),o['wire339']))
        self.assertEqual((o['matched_replies'],o['parked'],o['drain'],o['admission']),(339,[1]*8,[0]*13,0))
        self.assertEqual([x['serial'] for x in b['setup']['bindings']],[312,314])
        self.assertEqual([x['observed_cell_change'] for x in b['setup']['bindings']],[[0,0x2000a040],[0,0x2000a050]])
        self.assertFalse(b['physical'] or b['electrical_irq_observed'] or b['drain'])
        mod=runpy.run_path(str(W/'02-register-binding/register_binding.py'))
        for t in b['trials']:
            cap=t['capture'];proof=mod['check_completion'](cap)
            self.assertEqual(proof['retired'],t['retired'])
            self.assertEqual([row[2] for row in proof['retired'] if row[1] in (0x8400c4a0,0x8400c4e0)],
                             [0x2000a050,0x2000a048])
            broken=deepcopy(cap);row=next(row for row in broken['events'] if row[1]==0x8400c4a0)
            row[2]=0x1ec0d030
            with self.assertRaises(mod['Reject']):mod['check_completion'](broken)

    def test_nonlinear_bytes_wraps_and_retention(self):
        m=get(D/'MANY.json');p=get(INGRESS/'PAIR.json')['build'];s,e=m['cohorts']['selected'],m['cohorts']['experimental']
        self.assertEqual((s['code'],e['code'],s['observations']),(p['selected']['code'],p['code'],e['observations']))
        self.assertNotEqual(s['published_data'],e['published_data'])
        for c in (s,e):self.assertEqual((c['completed'],c['retention'],c['stale']),(20,330,20))
        self.assertEqual(m['pair'],sha(INGRESS/'PAIR.json'))
        self.assertFalse(m['physical'] or m['irq_injected'] or m['mac80211_acceptance'] or m['installable'])
        for file,h in m['sources'].items():self.assertEqual(sha(D/file),h)
        for marker in (0,1):
            rows=[r for r in m['rx_trials'] if r['marker']==marker]
            self.assertEqual({r['n'] for r in rows},set(range(2,8)))
            self.assertEqual({tuple(r['wraps']) for r in rows if r['n']==7},
                             {(0,0,0),(0,0,1),(0,1,0),(1,0,0),(1,1,1)})
            for row in rows:
                n=row['n'];skb=row['skb']
                ethernet=bytes.fromhex('02000000000202000000000188b5')+b''.join(
                    sha256(struct.pack('<III',n,marker,i)).digest() for i in range(55))[:1754]
                self.assertEqual((skb['sha256'],skb['bytes'],skb['fragments'],skb['frontier']),
                                 (sha256(ethernet).hexdigest(),1768,n-1,'ieee80211_rx_list'))
                self.assertEqual(len(set(skb['pages'])),n);self.assertEqual(row['retention'][0],3*n)
                if n==7:self.assertEqual([(v['kind'],v['retired']) for v in row['stale']],
                                         [('indication-stale',False),('address-stale',True)])

    def test_block_credit_and_descriptor_source_are_different_resources(self):
        f=get(D/'FRONT.json');self.assertEqual(len(f['trials']),12)
        for path,h in f['source'].items():self.assertEqual(sha(D/path),h)
        for row in f['trials']:
            n=row['fragments'];a=row['assembly'];self.assertEqual(sum(x[-1] for x in row['blocks']),n)
            self.assertEqual([v[1] for v in a['block_credits']],[3,10] if n>5 else [3])
            self.assertEqual(len(a['links']),int(n>=5))
            self.assertEqual([v[0] for v in a['enqueue']],[7,13,2,21,4,26,19][:n])
            self.assertEqual([v[1] for v in a['ids']],[v[0] for v in a['enqueue']])
            self.assertEqual(sum(v[-1] for v in a['enqueue']),1800)
            self.assertTrue(all(v[1:5]==[1800,0,0,1] for v in a['enqueue']))
        self.assertFalse(f['physical'])

    def test_writer_raw_vs_defined_and_selected_boundaries(self):
        w=get(D/'WRITER.json')
        self.assertEqual((w['defined_pairs'],w['raw_equal_pairs'],w['held_pairs']),(21,7,3))
        self.assertEqual(w['code'],get(INGRESS/'PAIR.json')['build']['selected']['code'])
        self.assertEqual({k:(v['start'],v['bytes']) for k,v in w['functions'].items()},
                         dict(writer=(0x8400f528,272),publication=(0x8405402c,16)))
        self.assertTrue(all(v['fixture']==v['selected'] and not v['differing_offsets'] for v in w['functions'].values()))
        self.assertFalse(w['installed'] or w['physical'])
        for n,h in w['source'].items():self.assertEqual(sha((D if n=='writer_qualify.py' else W/'07-descriptor-writer')/n),h)
