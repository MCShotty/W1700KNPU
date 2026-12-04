"""Portable contracts for the linked stage, checked loader, and independently scoped RX observations."""
import hashlib
import json
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
D=ROOT/'research/checkpoints/2026-12-04-npu-stage-consumer'
P=D.with_name('2026-12-04-rx-reader')
FW=ROOT/'firmware/npu/rx-consumer'
def get(name):return json.loads((D/(name+'.json')).read_bytes())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()


class StageConsumer(unittest.TestCase):
    def test_raw_lineage_and_firmware_sources(self):
        pair=get('STAGE_PAIR');b=pair['build'];raw=get('STAGE_RAW')['evidence'];audit=raw['audit']
        prior=json.loads((P/'READER_PAIR.json').read_bytes())['build']
        self.assertEqual((b['parent_code'],b['parent_data']),(prior['code'],prior['data']))
        self.assertEqual(b['source'],{p.name:sha(p) for p in FW.iterdir() if p.is_file()})
        self.assertEqual(b['production_lock_sha256'],sha(ROOT/'firmware/source-lock.json'))
        self.assertEqual(tuple(audit[k] for k in ('code','data','elf','body_sha256')),tuple(b[k] for k in ('code','data','elf','body_sha256')))
        self.assertEqual((b['site'],b['entry'],b['resume'],b['body_bytes']),(0x8400e51e,0x84054b00,0x8400e636,896))
        self.assertEqual(audit['preserved']['primary_rx'],[0x8400e500,0x8400e510])
        self.assertEqual(audit['data_code_digest_offsets'],[0x6440,0x6460])
        self.assertEqual(len(raw['refusals']),54)
        self.assertFalse(b['production_selected'] or pair['installable'] or pair['physical'])

    def test_loader_positive_repeat_and_negative_side_effects(self):
        p=get('STAGE_PAIR');rows=p['loader']['rows'];c=rows['candidate']
        self.assertEqual(c,rows['repeated'])
        self.assertTrue(c['checked_pair'] and c['published'] and c['exposed'])
        self.assertEqual((c['result'],c['copies'],c['copied']),(0,2,p['build']['code']))
        self.assertNotEqual(c['runtime_data'],c['data'])
        self.assertEqual(len(p['reader_cross']),2)
        for v in [rows['mixed-code'],rows['mixed-data'],rows['corrupt-data-payload'],*p['reader_cross'].values()]:
            self.assertEqual((v['result'],v['requests']),(-22,2))
            self.assertFalse(any(v[k] for k in ('copies','exposed','published','io_reads','io_writes','module_pins','random_calls')))

    def test_cold_park_is_not_post_admission_service(self):
        b=get('STAGE_BOOT');c=get('STAGE_PAIR')['loader']['rows']['candidate']
        self.assertEqual((b['code'],b['data_raw'],b['data_published']),(c['code'],c['data'],c['runtime_data']))
        self.assertFalse(any(b[k] for k in ('physical','forced_irq','forced_ready','post_load_elf','admission')))
        self.assertEqual(b['stage_hits'],{'detour':0,'linked_body':0})
        self.assertGreaterEqual(len(b['parked_samples']),2)
        for s in b['parked_samples']:self.assertEqual(s,{'parked':[1]*8,'admission':0})

    def test_bridge_and_original_outer_work_word(self):
        d=get('STAGE_BRIDGE')['evidence']
        self.assertFalse(d['cold_admission_tested'])
        for v in d['observations'].values():
            self.assertEqual({int(k) for k in v['gates']},{0x8400e440,0x8400e4d4})
            self.assertEqual(len(v['service']),6)
            for s in v['service']:
                self.assertEqual(s['idle_ticks'],0 if s['work'] else 10)
                self.assertEqual(s['frees'],[7,13] if s['feature']==1 and s['queued'] else [])
                self.assertEqual(s['returns'],[0]*len(s['frees']))

    def test_initial_empty_zero_prefix_and_disputed_pointer_reads(self):
        trials=get('SHAPES')['trials']
        self.assertEqual(len(trials),22)
        for head in (37,511):
            r={t['name']:t for t in trials if t['host_head']==head}
            self.assertEqual([(r[k]['accepted'],r[k]['commit']) for k in ('unowned-head','first-nonlast-limit','prefix-nonlast-limit')],
                             [(0,0),(0,1),(1,1)])
            for k,ptr in [('bad-last-ordinal',8),('bad-last-count',8),('bad-last-both',9)]:
                self.assertEqual((r[k]['accepted'],r[k]['status'],r[k]['scheduler'],r[k]['stats_pointer_reads']),(2,'bad-last',[],ptr))
                self.assertEqual(r[k]['credits'],[7,13])

    def test_late_siblings_remain_owned_only_beyond_the_retired_prefix(self):
        d=get('COOPERATIVE');self.assertFalse(d['physical'] or d['forced_ready'])
        want={'first-late':5,'two-late':7,'completed-producer-timeout':2,'cumulative-timeout':3}
        self.assertEqual(set(want),{r['name'] for r in d['trials']})
        for row in d['trials']:
            o=row['observed'];n=row['n'];done=want[row['name']]
            self.assertEqual(len(o['free_ids']),done)
            self.assertEqual([bool(bytes.fromhex(x)[8]&1) for x in o['stage_records']],[False]*done+[True]*(n-done))
            self.assertEqual((o['producer']-o['stage'])%128,n-done)
            self.assertEqual(o['complete'],done==n)
            self.assertEqual(len(o['copies']),n if o['complete'] else 0)

    def test_counter_rollover_uses_the_real_delay_and_live_budget(self):
        d=get('ROLLOVER');self.assertFalse(d['delay_skipped'] or d['counter_seeded'] or d['physical'])
        for key,last,miss,branch in [('edge',65535,65535,False),('full',65536,0,True)]:
            v=d['cases'][key];n,c=v['native'],v['consumer'];m=c['marks'][str(last)];s=n['samples'][str(last)]
            self.assertEqual((c['completed_delays'],n['completed_delays']),(last,last))
            self.assertEqual((m['miss'],s['a0'],m['backedge'],s['backedge'],s['countdown_left']),(miss,miss,branch,branch,0))

    def test_held_copy_has_no_return_or_release(self):
        d=get('STAGE_PRESSURE')['evidence']
        for cohort in d['copy'].values():
            c=cohort['resume'];self.assertEqual(len(c['cuts']),2)
            for cut in c['cuts']:self.assertEqual((cut['effects'],cut['copies'],[x['ret'] for x in cut['calls']]),(0,0,[None]))
            self.assertEqual(c['final']['copies'],2)
            self.assertEqual(cohort['wrong-hart']['effects'],[])
            self.assertIsNone(cohort['wrong-hart']['final']['calls'][0]['ret'])
        p=d['pressure'];self.assertEqual(len(p),6)
        self.assertEqual([c['result'] for c in p['immediate-retry']['trace']['calls']],[0xffffffff,0,0])
        self.assertEqual([c['result'] for c in p['held-to-exhaustion']['trace']['calls']],[0xffffffff]*6)

    def test_linux_handoff_retains_incomplete_prefixes_and_checks_marker_bytes(self):
        d=get('STAGE_LINUX')['evidence'];self.assertFalse(any(d[k] for k in ('physical','irq_injected','mac80211_acceptance','drain_observed','installable')))
        t=d['trials'];markers={}
        self.assertEqual(len(t),60);self.assertEqual({r['n'] for r in t},{2,5,7})
        for r in t:
            n=r['n'];s=r['skb'];self.assertEqual((s['bytes'],s['fragments'],s['frontier'],r['retained_count']),(1768,n-1,'ieee80211_rx_list',n))
            sel,new=(r['native'][k] for k in ('selected','new'))
            self.assertEqual(sel['index_writes'],new['index_writes'])
            for side in (sel,new):self.assertEqual([x[1] for x in side['returns']],[0]*(n-1)+([-1,0] if r['busy'] else [0]))
            markers.setdefault((r['case'],n,r['busy']),set()).add(s['sha256'])
        self.assertEqual((len(markers),{len(x) for x in markers.values()}),(30,{2}))

    def test_selected_owner_does_not_admit_the_experimental_stage(self):
        s=get('OWNER_STAGE');a=get('OWNER_AUDIT');v=s['terminal']
        self.assertEqual(a['pins']['checked_transcript_rows'],s['matched_replies'])
        self.assertEqual((s['matched_replies'],a['stage']['reconstructed_wire_boundaries']),(339,678))
        self.assertEqual([(x.get('before_serial'),x.get('serial')) for x in s['changes']],[(10,None),(None,305),(None,338)])
        self.assertEqual(a['stage']['terminal'],v)
        self.assertEqual(a['stage']['gate_first_sample_passing'],{'outer_mode':'338.after','staging_feature':None,'startup':None})
        self.assertEqual([v['cells'][k] for k in ('mode','service','start','feature','producer','consumer','admission')],[3,1,0,0,0,0,0])
        self.assertEqual((v['fifo']['owned'],set(v['counters'].values()),s['parked'],s['drain']),(0,{0},[1]*8,[0]*13))
        self.assertFalse(s['hardware'] or s['experimental'])

    def test_worker_routes_and_qualified_artifacts(self):
        w=get('WORKERS');self.assertEqual((w['route'],w['model'],w['effort']),('https://api.openai.com/v1/responses','gpt-6.2-sol','max'))
        self.assertEqual((len(w['roles']),sum(r['confirmed_calls'] for r in w['roles'].values()),w['confirmed_calls']),(12,74,88))
        for role,r in w['roles'].items():
            self.assertEqual(r['integrated_files'],{p.name:sha(p) for p in (D/'workers'/role).iterdir() if p.is_file()})
            for f,v in r['proofs'].items():self.assertEqual(sha(D/f),v)
        e=get('EXPLORERS');self.assertEqual((e['route'],e['model'],e['effort'],len(e['children']),e['workers_via_v2']),
                                           ('multi_agent_v2','gpt-6-luna','xhigh',2,False))
        self.assertEqual(get('LINKED_REVIEW')['elf'],get('STAGE_PAIR')['build']['elf'])
