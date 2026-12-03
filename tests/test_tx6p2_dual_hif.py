"""Portable regressions for paired startup and independently invoked NPU staging."""
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

CHECK = Path(__file__).resolve().parents[1]/'research/checkpoints'
HERE = CHECK/'2026-12-04-radio-start-compare'


class DualHif(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.e=json.loads((HERE/'EVIDENCE.json').read_bytes())

    def test_selected_cohorts_and_historical_scope(self):
        p=(CHECK/'2026-12-04-radio-ready-unwind/EVIDENCE.json').read_bytes()
        prev=json.loads(p)
        self.assertEqual(self.e['predecessor'],sha256(p).hexdigest())
        self.assertEqual(self.e['modules'],prev['modules'])
        self.assertEqual(self.e['source_lock'],prev['source_lock'])
        physical=self.e['comparison']['historical']
        self.assertEqual([physical['primary'],physical['companion']],['14c3:7990','14c3:7991'])
        self.assertEqual(physical['companion_link'],'5.0 GT/s x1')
        self.assertTrue(physical['companion_enabled_before_primary'])
        self.assertFalse(physical['recognition_register_captured'])
        self.assertFalse(any(self.e[k] for k in ('current_fit','current_radio_ready','hardware')))
        for n,pin in self.e['older_modules'].items():
            self.assertEqual(pin,json.loads((CHECK/'2026-09-23-nonoc-flash/summary.json').read_bytes())['installed_module_sha256'][n])

    def test_cases_and_same_wire_contract(self):
        r=self.e['comparison']
        self.assertEqual(r['matched_fresh_pci_submissions'],867)
        self.assertEqual((r['previous_scatter_descriptors'],r['previous_ram_controls']),(842,21))
        self.assertEqual((r['scatter'],r['controls'],r['header_bytes']),(842,25,64))
        self.assertEqual(r['commands'],{'238':842,'16':2,'5':1,'1':18,'2':3,'7':1})
        self.assertEqual(r['starts'],[[0x916400,1],[0,8],[0,4]])
        self.assertEqual(r['ready_read_path'],['mt7996_rr','mt76_mmio_rr','primary BAR+0xe00f0'])
        self.assertEqual(len(r['cases']),6)
        for key,row in r['cases'].items():
            cohort,mode=key.split('-')
            self.assertEqual(row['ownership_polls'],2 if mode=='paired' else 1)
            self.assertEqual(row['ready_reads'],101)
            self.assertEqual(row['recognition_reads'],0 if mode=='single' else 1+int(key=='current-paired'))
            self.assertEqual(row['kernel_link'],key=='current-paired')
        self.assertNotEqual(r['transport_sha256'],r['packets_sha256'])

    def test_full_probe_routing_and_held_identities(self):
        r=self.e['joined'];m=r['moved_requested_registers']
        self.assertEqual(set(m),{'tx0','band2','rro2','txfree2'})
        self.assertTrue(all(b-a==0x4000 for a,b in m.values()))
        self.assertEqual(r['routing']['0xd7030']&0x700001,0x100001)
        self.assertEqual(r['routing']['0xd4154']&8,8)
        self.assertEqual(r['poll'],dict(reads=101,sleeps=101,success=False))
        self.assertEqual((r['pci_return'],r['reprobe_returns'],r['irq_handlers_freed'],r['pci_vectors_freed']),
                         (-5,[-16,-16],4,2))
        self.assertEqual(r['transfer']['retired'],842)
        self.assertFalse(r['transfer']['physical_completion'])

    def test_independent_npu_caller_does_not_register_the_radio(self):
        r=self.e['independent_npu']
        self.assertTrue(r['original_radio_entry_unadvanced'])
        self.assertEqual(r['radio_commands'],0)
        self.assertEqual(r['tx_bytes'],[131072]*2+[262144]*4)
        self.assertEqual(r['duplicate_prepare'],-16)
        self.assertEqual(r['npu_operations'],[1,2,2,2,3])
        self.assertEqual((r['rro_bytes'],r['allocated'],r['published'],r['phase']),([65536]*3,3,1,'building'))
        self.assertEqual(r['element_sha256'],sha256(struct.pack('<II',0,0xff000000)*8192).hexdigest())
        self.assertEqual(r['element_effects'],dict(table_store=1,table_read=2,clear=16384,sign=8192,
                                                 check_sign=8192,check_word=16384))
        self.assertEqual(r['journal_bytes'],30356)
        self.assertEqual(r['open_matched_protected_spans'],15)
        self.assertEqual(r['physical_drains'],0)
        self.assertEqual(r['capacity'],dict(page_bytes=4096,pool_pages=4096,observed_pages=493,
                                           remaining_extents_projected=136,projected_total_pages=2655,
                                           projected_high_water_pages=2656,remaining_extents_allocated=False))


def load_tests(loader,suite,pattern):
    sys.path.insert(0,str(HERE))
    try:
        spec=importlib.util.spec_from_file_location('dual_hif_compare_tests',HERE/'test_trace_compare.py')
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        suite.addTests(loader.loadTestsFromModule(module))
    finally:
        sys.path.remove(str(HERE))
    return suite
