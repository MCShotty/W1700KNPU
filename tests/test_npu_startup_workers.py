"""Software contracts for the additional direct-worker draft implementations and independently measured behavior."""
from hashlib import sha256
import json
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
D=ROOT/'research/checkpoints/2026-12-05-npu-startup-workers'
def get(n):return json.loads((D/(n+'.json')).read_bytes())
def sha(p):return sha256(p.read_bytes()).hexdigest()


class StartupWorkers(unittest.TestCase):
    def test_direct_workers_submitted_and_qualified(self):
        w=get('WORKERS');q=get('QUALIFIED')
        self.assertEqual((w['route'],w['model'],w['effort'],len(w['workers'])),
                         ('https://api.openai.com/v1/responses','gpt-6.2-sol','max',12))
        self.assertEqual(set(w['workers']),set(q))
        for name,row in w['workers'].items():
            self.assertEqual(row['runs'][-1]['status'],'submitted')
            self.assertEqual(row['integrated'],{p.name:sha(p) for p in (D/'workers'/name).iterdir() if p.is_file()})
            if int(name[:2]) in (1,2,3,6,7,8,11):
                self.assertTrue(q[name]['hosted_test'] and q[name]['rv32'] and q[name]['functions'])
            else:
                self.assertGreater(q[name]['unittest_cases'],0);self.assertEqual(q[name]['skips'],0)

    def test_id_ring_and_memfill_order(self):
        r=get('PRIMITIVES');old=get('FILL_FIRST');new=r['fill'];first=old['fill']
        self.assertEqual((first['stats']['functional'],first['stats']['exact_order_and_width']), (1043,47))
        self.assertEqual(first['first_difference']['count'],2)
        self.assertNotEqual(first['stream_sha256'][0],first['stream_sha256'][1])
        self.assertEqual(new['cases'],1043)
        self.assertEqual(new['stats'],{'functional':1043,'exact_order_and_width':1043})
        self.assertEqual(new['stream_sha256'],[first['stream_sha256'][0]]*2)
        self.assertIsNone(new['first_difference'])
        self.assertEqual([v['events'] for v in r['id_ring']],[8196,8196])
        for i in r['id_ring']:self.assertEqual(i['returned_end'],i['lookup']+0x4000)
        self.assertFalse(r['linked_into_firmware'] or r['physical'])
        table=get('FILL_DISPATCH')
        self.assertEqual(table['selected_code'],r['selected_code'])
        self.assertEqual([int(x['pc'],16) for x in table['instructions'] if x['op']=='sb'],list(range(0x840103e4,0x84010420,4)))

    def test_lookup_catalog_and_two_real_bootstrap_callers(self):
        x=get('LOOKUPS');self.assertEqual(x['table_ids'],[1,2,3,4,6,7,8,9,10,11]);cases=list(x['cases'].values())
        self.assertEqual(len(cases),34)
        for v in cases:
            if v['routine']=='slots':self.assertEqual((v['events'],v['returned']), (2050,v['provider_base']+0x8000))
            elif v['routine']=='anchor':self.assertEqual([q[1] for q in v['calls']], [0x84005200,0x840048f4])
            else:self.assertEqual(bool(v['calls']),v['args'][1]==1 and v['args'][2] not in x['table_ids'])
        self.assertFalse(x['selected_allocator_executed'] or x['physical'] or x['linked_into_firmware'])

    def test_rx_initializer_six_failure_schedules(self):
        x=get('RX_SETUP');self.assertEqual(x['source'],sha(D/'workers/02-rx-setup/routine.c'))
        rows=x['cases'];self.assertEqual(len(rows),6)
        for k,z in rows.items():
            self.assertEqual(z['allocation_calls'],2048)
            self.assertEqual(z['issued']+len(z['refused']),2048)
            self.assertEqual(z['failed_counter'],((0xfffffffe if 'wrap' in k else 0)+len(z['refused']))&0xffffffff)
            self.assertEqual(z['filled_counter'],((0xfffffffe if 'wrap' in k else 0)+z['issued'])&0xffffffff)
            self.assertGreater(z['events'],16000)
        self.assertEqual(rows['end-of-first']['refused'],[1023])
        self.assertEqual(rows['start-of-second']['refused'],[1024])
        self.assertFalse(x['linked_into_firmware'] or x['device_irq'] or x['physical'])

    def test_actual_loader_views_and_exclusive_source_coverage(self):
        a=get('ACTUAL_LINK');c=a['checked'];v=get('COVERAGE');r=v['report']
        leaf=D.with_name('2026-12-05-cold-init-leaves');pair=json.loads((leaf/'PAIR.json').read_bytes())['build']
        self.assertEqual(a['leaf'],sha(leaf/'PAIR.json'))
        self.assertEqual((c['static_raw_integrity'],c['published_data_identity'],c['gate_entry']),('verified','verified',0x84047000))
        for relocation in c['relocations']:
            w=pair['redirected'][relocation['helper']]
            self.assertEqual((relocation['old_target'],relocation['new_target'],relocation['jalr']),(w['old'],w['new'],w['jalr']))
        self.assertEqual(len(a['wrong_view_refusals']),5)
        self.assertTrue(v['full_claim_refused']);self.assertFalse(r['fully_reconstructed'])
        self.assertEqual(r['exclusive_bytes']['linked_owned_union'],198+536)
        self.assertEqual(r['exclusive_bytes']['isolated_leaf_text_not_added'],540)
        self.assertFalse(c['receipt_production_selected'] or a['physical'] or v['hardware'])
