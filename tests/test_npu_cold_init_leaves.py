"""The integrated helpers are real selected-image descendants, not proof of an admitted physical device."""
from hashlib import sha256
import json
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
D=ROOT/'research/checkpoints/2026-12-05-cold-init-leaves'
P=D.with_name('2026-12-04-npu-cold-admission')
FW=ROOT/'firmware/npu/cold-init'
def get(k):return json.loads((D/(k+'.json')).read_bytes())
def sha(p):return sha256(p.read_bytes()).hexdigest()


class ColdInitLeaves(unittest.TestCase):
    def test_pair_lineage_and_protected_call_sites(self):
        pair=get('PAIR');b=pair['build'];parent=json.loads((P/'COLD_PAIR.json').read_bytes())['build']
        self.assertEqual((b['parent_code'],b['parent_data'],b['production_lock']),(parent['code'],parent['data'],sha(ROOT/'firmware/source-lock.json')))
        self.assertEqual(b['source'],{n:sha(FW/(n+'_init.c')) for n in ('l2','tables','aux')})
        self.assertEqual((b['linker'],b['header']),(sha(FW/'pair.ld'),sha(FW/'leaf_io.h')))
        self.assertEqual(b['leaf_bytes'],536)
        expected={'w17_first':('l2',0x8400d1a0,0x84055622),'w17_second':('tables',0x8400d1d4,0x84055632),
                  'w17_aux_init':('aux',0x8400981c,0x840556aa)}
        self.assertEqual(set(b['redirected']),set(expected))
        for f,(n,old,site) in expected.items():
            self.assertEqual(b['redirected'][f],dict(old=old,new=b['symbols'][n]['pc'],jalr=site))
        self.assertFalse(pair['production_selected'] or pair['physical'])

    def test_published_effects_and_loader_refusals(self):
        p=get('PAIR');isolated=get('LEAVES');rows=p['loader']['rows'];c=rows['candidate']
        self.assertEqual(c,rows['repeated'])
        self.assertEqual((c['code'],c['copied'],c['data'],c['result'],c['copies']),(p['build']['code'],p['build']['code'],p['build']['raw_data'],0,2))
        self.assertTrue(c['published'] and c['exposed'] and c['checked_pair'])
        self.assertNotEqual(c['data'],c['runtime_data'])
        for bad in [rows[k] for k in ('mixed-code','mixed-data','corrupt-data-payload')]+list(p['adjacent_negative'].values()):
            self.assertEqual((bad['requests'],bad['result']),(2,-22))
            self.assertFalse(any(bad[k] for k in ('exposed','copies','published','io_reads','io_writes','module_pins','random_calls')))
        self.assertNotEqual(isolated['section_bytes'],p['build']['leaf_bytes'])
        for n,length in {'l2':3,'tables':174,'aux':6164}.items():
            ref=isolated['leaves'][n]['cases'];steps=p['selected_native'][n]
            self.assertEqual([z['seed'] for z in steps],[1,2,7])
            self.assertEqual([(z['events'],z['event_digest'],z['clear_words']) for z in steps],
                             [(length,z['event_digest'],z['clear_words']) for z in ref])
        self.assertEqual(p['selected_native']['l2'][-1]['clear_words'],65536)

    def test_real_coordinator_entered_every_compiled_leaf_and_parked(self):
        boot=get('BOOT');p=get('PAIR');rows=p['loader']['rows'];b=p['build'];s=boot['sequence']
        self.assertEqual(boot['pair'],sha(D/'PAIR.json'))
        self.assertEqual((boot['pre']['code']['sha256'],boot['pre']['runtime_data']['sha256']),(rows['candidate']['copied'],rows['candidate']['runtime_data']))
        self.assertEqual([e['label'] for e in s],['public','bridge','l2.entry','clear','l2.return','tables.entry','tables.return','aux.entry','registration','aux.return','gate_call','gate'])
        for n in ('l2','tables','aux'):
            hit,=[e for e in s if e['label']==n+'.entry']
            self.assertEqual(hit['pc'],b['symbols'][n]['pc'])
        self.assertEqual(s[3]['a'],[0x3e880000,0,0x40000])
        self.assertEqual((s[8]['a'],s[-1]['pc'],s[-1]['ra'],boot['clear_words']),([0x5f,0x84008f6e,1],0x84047000,0x8400e37e,65536))
        self.assertEqual(set(boot['post_clear_observer_boundary'].values()),{b['symbols']['tables']['pc']})
        self.assertEqual(boot['closed_samples'],[dict(parked=[1]*8,admission=0)]*5)
        self.assertFalse(boot['after_gate_hits'] or boot['hardware_release'] or boot['physical_data_irq_proven'])

    def test_ghidra_and_all_worker_submissions(self):
        w=get('WORKERS');g=get('GHIDRA');b=get('PAIR')['build']
        self.assertEqual((g['elf'],g['provider']['id'],g['pc'],g['bytes']),(b['elf'],'ghidra',hex(b['symbols']['aux']['pc']),250))
        self.assertEqual([s.split(': ')[1].split()[0] for s in g['io_instructions']],['lw','sw']*3)
        self.assertEqual((w['route'],w['model'],w['effort'],len(w['workers'])),('https://api.openai.com/v1/responses','gpt-6.2-sol','max',4))
        for k,row in w['workers'].items():
            self.assertEqual(row['runs'][-1]['status'],'submitted')
            self.assertEqual(row['integrated'],{p.name:sha(p) for p in (D/'workers'/k).iterdir() if p.is_file()})
        self.assertEqual(w['workers']['04-leaf-oracle']['runs'][0]['status'],'interrupted')
