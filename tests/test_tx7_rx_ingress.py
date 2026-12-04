"""Portable controls for native RX indication, FIFO reconstruction and nonlinear Linux receive evidence."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

ROOT=Path(__file__).resolve().parents[1];D=ROOT/'research/checkpoints/2026-12-04-rx-staging-ingress'
PRE=D.with_name('2026-12-04-rx-delivery');SEL=D.with_name('2026-12-04-rx-order-pair')
C=runpy.run_path(str(D/'ingress_contract.py'))
def get(p):return json.loads(p.read_bytes())
def sha(b):return sha256(b).hexdigest()

class RxIngress(unittest.TestCase):
    def test_two_source_pair_and_c_loader_rejects_mixing(self):
        p=get(D/'PAIR.json');b=p['build'];s=get(PRE/'SCHEDULER.json')
        self.assertEqual((b['scheduler_code'],b['scheduler_data']),(s['build']['code'],s['build']['data']))
        self.assertEqual(b['selected']['lock'],get(SEL/'TX7.json')['source_lock'])
        self.assertEqual(b['source'],{n:sha((ROOT/'firmware/npu/rx-staging'/n).read_bytes()) for n in ('enqueue.c','enqueue.ld')})
        self.assertEqual((b['native_bytes'],b['original_bytes'],b['data_changed']),(358,684,32))
        self.assertEqual(len(b['negatives']),6);self.assertFalse(p['production'] or p['physical'] or b['selected_by_production_lock'])
        r=p['loader']['rows'];self.assertEqual(r['candidate'],r['repeated'])
        self.assertEqual((r['candidate']['code'],r['candidate']['data']),(b['code'],b['data']))
        self.assertEqual(p['loader']['binary'],get(PRE/'SCHEDULER.json')['loader']['binary'])
        for d in [r[k] for k in ('mixed-code','mixed-data','corrupt-data-payload')]+list(p['intermediate_cross'].values()):
            self.assertEqual((d['result'],d['requests']),(-22,2))
            self.assertFalse(any(d[k] for k in ('copies','published','exposed','io_writes','module_pins','random_calls')))

    def test_all_fifo_cursors_and_lock_paths(self):
        p=get(D/'ENQUEUE.json')
        self.assertEqual((p['cases'],p['primary_heads'],p['staged_heads']),(6400,512,128))
        self.assertEqual(p['trace'],'bcac6465b53dcfed7c94aa8ec5095451694c6b249eb87cfacfbe9c5af55526b6')
        self.assertTrue(p['group2_alias'] and p['exact_widths'] and p['native_semaphore'] and p['self_comparison_rejected'])
        self.assertFalse(p['physical']);self.assertEqual(len(p['samples']),12)

    def test_source_bound_receipt_and_five_host_outcomes(self):
        r=get(D/'RECEIVE.json')
        self.assertEqual(r['variants'],['selected-tx7','source-ring','source-ring-and-enqueue'])
        self.assertEqual(r['source'],{p.name:sha(p.read_bytes()) for p in D.glob('*.py') if p.name not in ('capture_owner.py','qualify.py')})
        self.assertEqual(len(r['flows']),8)
        self.assertEqual({(x['head'],x['marker'],tuple(x['split'])) for x in r['flows']},
                         {(h,m,s) for h in (37,511) for m in (0,1) for s in ((984,816),(1200,600))})
        for f in r['flows']:C['flow'](f)

    def test_upstream_writes_both_software_records(self):
        for f in get(D/'RECEIVE.json')['flows']:
            self.assertEqual(f['native_initializer']['selectors'],[0x102,0x104,0x103,0x105])
            self.assertTrue(f['native_initializer']['stopped_before_checked_stats'])
            self.assertEqual(f['enqueue_args'],[[id,1800,0,0,1,flag,n] for id,flag,n in
                                               zip((7,13),(0x44,0x4a),f['split'])])
            self.assertEqual(f['record_clear'],['ffffffff0000000000a5a5a5']*2)
            self.assertEqual([a for _,a,_ in f['indication_posts']],[0,0x108])

    def test_incomplete_fragment_preserves_both_buffers(self):
        for f in get(D/'RECEIVE.json')['flows']:
            a,b,c,d,e=f['host']
            self.assertEqual(a['trace'],[[0,0],[0,4],[1,0]])
            self.assertEqual(c['trace'],[[0,0],[0,4]])
            self.assertEqual(e['trace'],[[0,0],[0,4],[1,0],[1,4]])
            self.assertFalse(a['services'] or c['services'] or e['services'])
            self.assertEqual(b['frontier'],'ieee80211_rx_list')
            self.assertEqual(d['frontier'],'sk_skb_reason_drop')

    def test_distinct_payloads_and_nonadjacent_fragment(self):
        r=get(D/'RECEIVE.json')
        for head in (37,511):
            for split in ((984,816),(1200,600)):
                pair=[f for f in r['flows'] if f['head']==head and tuple(f['split'])==split]
                self.assertNotEqual(pair[0]['snapshots'][1]['pages'],pair[1]['snapshots'][1]['pages'])
                self.assertEqual(pair[0]['snapshots'][1]['descriptors'],pair[1]['snapshots'][1]['descriptors'])
                for f in pair:
                    skb=f['host'][1]['skb'];self.assertEqual((skb[0],skb[1],skb[2]),(1768,split[1],split[0]-32))
                    self.assertEqual((skb[7],skb[9],skb[10]),(1,128,split[1]))
        l=r['linux']['layout'];self.assertEqual(l[:4],[0xffffff8000000000,0xfffffffec0000000,12,64])
        self.assertEqual(l[5]-l[4],0x9080)
        self.assertEqual(set(r['linux']['kernel_functions']),{'skb_add_rx_frag_netmem','skb_pull'})

    def test_stale_generations_do_not_enqueue(self):
        r=get(D/'RECEIVE.json')['stale'];self.assertEqual(len(r),8)
        for x in r:
            self.assertEqual((x['record_writes'],x['enqueues'],x['copies'],x['source_returns']),(0,0,0,[]))
            self.assertFalse(x['physical'])
            if x['mode']=='stale':self.assertFalse(x['ports'])
            else:self.assertEqual(len(x['ports']),2)

    def test_missing_data_or_overclaimed_ownership_is_rejected(self):
        f=get(D/'RECEIVE.json')['flows'][0]
        for mode in ('one-page','no-barrier','flatten','bytecount','fake-accept','source-id','duplicate-call','short-copy','link'):
            with self.subTest(mode=mode):
                d=deepcopy(f)
                if mode=='one-page':d['host'][1]['events'].remove('sync1')
                elif mode=='no-barrier':d['host'][1]['events'].remove('dmb')
                elif mode=='flatten':d['host'][1]['skb'][1]=0
                elif mode=='bytecount':d['host'][1]['skb'][0]=1800
                elif mode=='fake-accept':d['host'][1]['mac80211_acceptance']=True
                elif mode=='source-id':d['source_returns']=[7,7]
                elif mode=='duplicate-call':d['record_writers']=[0x8400c900]
                elif mode=='short-copy':d['copies'][1]-=1
                elif mode=='link':d['host'][1]['pages'][1]='0'*64
                with self.assertRaises(ValueError):C['flow'](d)

    def test_eight_hart_reset_from_actual_loader_outputs(self):
        b=get(D/'BOOT.json');p=get(D/'PAIR.json')
        self.assertEqual(b['code'],p['build']['code']);self.assertEqual(b['data_raw'],p['build']['data'])
        self.assertEqual(b['data_published'],p['loader']['rows']['candidate']['runtime_data'])
        self.assertNotEqual(b['data_raw'],b['data_published']);self.assertEqual(b['events']['parked'],[1]*8)
        self.assertEqual((len(b['events']['setup']),len(b['events']['strict_denials'])),(6,3))
        self.assertFalse(b['physical'] or b['post_load_elf'] or b['forced_ready'] or b['admission'])
        self.assertTrue(b['pre_load_symbol_observers_only'])

if __name__=='__main__':unittest.main()
