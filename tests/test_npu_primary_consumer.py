"""Portable contracts for both primary lanes on the checked TX7-derived pair."""
import hashlib
import json
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
D=ROOT/'research/checkpoints/2026-12-04-primary-rx-workers'
STAGE=D.with_name('2026-12-04-npu-stage-consumer')
FW=ROOT/'firmware/npu/rx-primary'
def read(name):return json.loads((D/(name+'.json')).read_bytes())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()


class PrimaryConsumer(unittest.TestCase):
    def test_source_link_and_independent_raw_validation(self):
        p=read('PRIMARY_PAIR');b=p['build'];a=read('PRIMARY_RAW')['evidence'];old=read('REJECTED_PAIR')['build']
        self.assertEqual(b['source'],{f.name:sha(f) for f in FW.iterdir() if f.is_file()})
        self.assertEqual(b['production_lock_sha256'],sha(ROOT/'firmware/source-lock.json'))
        self.assertEqual(b['stage_pair'],sha(STAGE/'STAGE_PAIR.json'))
        self.assertEqual((b['body_bytes'],old['body_bytes'],b['site'],b['entry']),(460,384,0x8400a3f6,0x84055200))
        self.assertEqual(tuple(b[k] for k in ('code','data','elf','body_sha256')),tuple(a[k] for k in ('code','data','elf','body_sha256')))
        self.assertEqual((a['public_bytes'],a['selected_defer']['adapter_bytes'],a['selected_defer']['native_site'],
                          a['selected_defer']['lane0_epilogue']),(426,34,0x8400a5b6,0x8400a4fa))
        self.assertEqual(a['data_code_digest_offsets'],[0x6440,0x6460])
        self.assertFalse(b['production_selected'] or p['hardware'] or p['installable'])

    def test_loader_exposes_only_matched_components(self):
        p=read('PRIMARY_PAIR');rows=p['loader']['rows'];v=rows['candidate'];self.assertEqual(v,rows['repeated'])
        self.assertEqual((v['result'],v['copies'],v['copied']),(0,2,p['build']['code']))
        self.assertTrue(v['checked_pair'] and v['published'] and v['exposed']);self.assertNotEqual(v['runtime_data'],v['data'])
        for r in [rows['mixed-code'],rows['mixed-data'],rows['corrupt-data-payload'],*p['stage_cross'].values()]:
            self.assertEqual((r['result'],r['requests']),(-22,2))
            self.assertFalse(any(r[k] for k in ('copies','exposed','published','io_reads','io_writes','module_pins','random_calls')))

    def test_negative_control_was_loader_valid_but_released_the_source(self):
        d=read('REJECTED_FIRST');p=read('REJECTED_PAIR')
        self.assertEqual((d['rejected_code'],p['loader']['rows']['candidate']['result']),(p['build']['code'],0))
        x,y=d['selected'][0],d['rejected'][0]
        self.assertEqual((x['owned'],x['cursor'],x['free_count']),([1],37,7))
        self.assertEqual((y['owned'],y['cursor'],y['free_count']),([0],38,8))
        self.assertNotIn(0x840528bc,y['edges']);self.assertIn(0x840528bc,x['edges'])

    def test_linked_refusal_takes_selected_code_then_reoffers_once(self):
        d=read('SELECTED_RETURN');self.assertEqual(d['pair'],sha(D/'PRIMARY_PAIR.json'))
        path=[0x8400a5b6,0x840528bc,0x8400a4fa,0x8400a516]
        self.assertEqual(len(d['cases']),7)
        for key,rows in d['cases']['retain-reoffer'].items():
            self.assertEqual(rows[0]['edges'][-4:],path)
            self.assertEqual([(x['owned'],x['cursor'],x['free_count']) for x in rows],[([1],37,7),([0],38,8),([0],38,8)])
            self.assertEqual('return-source' in rows[0]['actions'],False)
            self.assertEqual(rows[1]['actions'].count('return-source'),1)
            if key=='primary':self.assertEqual(rows[0]['edges'][:2],[0x8400a3f6,0x84055200])
        for case in d['cases'].values():
            names=[tuple(r['event_sha256'] for r in rows) for rows in case.values()]
            self.assertEqual(len(set(names)),1)

    def test_two_lanes_and_unreturned_calls(self):
        obs=read('PRIMARY_REAL')['evidence']['observations'];self.assertEqual(len(obs),40)
        for name in ('selected','reader','consumer','primary'):
            rows={(v['lane'],v['case']):v for v in obs if v['view']==name}
            for lane in (0,1):
                busy=rows[lane,'busy'];held=rows[lane,'held']
                self.assertEqual((busy['free_count'],busy['scheduler_returns'],busy['drained']),(lane,1,lane))
                self.assertEqual((held['free_count'],held['scheduler_returns'],held['gdma_copies']),(0,0,0))
            self.assertEqual((rows[0,'retry']['scheduler_attempts'],rows[0,'retry']['free_count']),(3,2))
        budgets=read('PRIMARY_BUDGET')['evidence']['trials'];self.assertEqual(len(budgets),8)
        for v in budgets:
            n=1 if v['lane'] else 256
            self.assertEqual((v['offered'],v['drained'],v['free_count'],v['gdma_copies']),(257,n,n,n))

    def test_leaf_timeline_separates_refusal_pending_publish_and_pending_free(self):
        d=read('PRIMARY_LEAF')['evidence'];self.assertTrue(d['synthetic_leaf_services'])
        self.assertEqual(len(d['cases']),17)
        for k,rows in d['cases'].items():
            n,c=rows['native'],rows['candidate']
            self.assertEqual((n['event_sha256'],n['initial'],n['final']),(c['event_sha256'],c['initial'],c['final']))
        for lane in (0,1):
            c=d['cases'][f'lane{lane}-refused']['candidate']
            self.assertEqual([v['service'] for v in c['calls']],['publish']+(['free'] if lane else []))
            for service in ('publish','free'):
                v=d['cases'][f'lane{lane}-{service}-pending']['candidate']
                self.assertEqual(v['outcome'],'pending-'+service)
                self.assertFalse(v['calls'][-1]['returned'])

    def test_cold_and_isolated_evidence_cannot_be_interchanged(self):
        a,b=read('PARENT_COLD'),read('PRIMARY_COLD')
        self.assertNotEqual(a['scope'],b['scope'])
        self.assertEqual(b['checked_publication']['data_published'],read('PRIMARY_PAIR')['loader']['rows']['candidate']['runtime_data'])
        self.assertEqual(b['primary_pair']['sha256'],sha(D/'PRIMARY_PAIR.json'))
        for r in (a,b):
            for sample in r['admission_and_park']['samples']:self.assertEqual(sample,{'admission':0,'parked':[1]*8})
            self.assertFalse(any(r['primary_pc_hits']['whole_native_boot'].values()))
        self.assertFalse(any(b[k] for k in ('physical','forced_irq','forced_ready','post_load_elf')))
        self.assertEqual(b['stage_hits'],{'detour':0,'linked_body':0})

    def test_complete_ethernet_only_after_owner_and_posted_credit(self):
        d=read('PRIMARY_LINUX_MATCH')['evidence'];self.assertEqual(len(d['trials']),8)
        self.assertFalse(any(d[k] for k in ('physical','real_client','irq_injected','mac80211_acceptance','production_selected')))
        seen=set()
        for row in d['trials']:
            seen.add((row['view'],row['head'],row['marker']))
            yes=[x for x in row['linux'] if x['result']=='skb'];self.assertEqual(len(yes),1)
            v=yes[0];self.assertEqual((v['cut'],v['mode'],v['frontier'],v['skb']['bytes']),('published','posted','ieee80211_rx_list',64))
            self.assertEqual(v['skb']['ethernet_sha256'],d['marker_ethernet_sha256'][str(row['marker'])])
            self.assertEqual(sum(x['result']=='retained' for x in row['linux']),5)
        self.assertEqual(seen,{(v,h,m) for v in ('selected','primary') for h in (37,511) for m in (0,1)})
        self.assertNotEqual(*d['marker_ethernet_sha256'].values())

    def test_checked_order_and_submitted_workers(self):
        d=read('PRIMARY_ORDER')['evidence'];self.assertEqual(len(d['views']),3)
        for v in d['views']:self.assertEqual([(f['pc'],f['word']) for f in v['fences']],
                                          [('0x8405402e','0x0ff0000f'),('0x84054034','0x0ff0000f')])
        w=read('WORKERS');self.assertEqual((w['model'],w['effort'],w['endpoint']),('gpt-6.2-sol','max','https://api.openai.com/v1/responses'))
        self.assertEqual((len(w['workers']),sum(len(x['runs']) for x in w['workers'].values()),w['confirmed_calls']),(12,21,166))
        for role,report in w['workers'].items():
            self.assertEqual(report['integrated_files'],{f.name:sha(f) for f in (D/'workers'/role).iterdir() if f.is_file()})
