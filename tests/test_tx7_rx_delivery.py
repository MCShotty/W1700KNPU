"""Verify checked RX pairs, causal host handoff, and limits without any private firmware inputs."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

ROOT=Path(__file__).resolve().parents[1];CK=ROOT/'research/checkpoints'
D=CK/'2026-12-04-rx-delivery';P=CK/'2026-12-04-rx-order-pair';FW=ROOT/'firmware/npu/rx-ring'
contract=runpy.run_path(str(D/'contract.py'))
def get(f):return json.loads(f.read_bytes())
def sha(b):return sha256(b).hexdigest()
def canonical(obj):return json.dumps(obj,sort_keys=True,separators=(',',':')).encode()


class RxQualification(unittest.TestCase):
    def test_pair_roles_and_loader_rejections(self):
        receipt=get(D/'SCHEDULER.json');build=receipt['build'];gate=receipt['loader'];rows=gate['rows']
        p=get(P/'TX7.json');self.assertEqual(build['parent']['lock'],p['source_lock'])
        self.assertEqual(p['pair'],{k:rows['parent'][k] for k in ('code','data')})
        self.assertTrue(build['production_lock_rejected']);self.assertFalse(build['default_selected'])
        self.assertEqual(build['sources'],{name:sha((FW/name).read_bytes()) for name in ('schedule.c','schedule.ld')})
        self.assertEqual((build['section_bytes'],build['original_function_bytes'],build['changed_data_bytes']),(308,500,32))
        self.assertEqual(set(build['negative']),{'mixed-code','mixed-data','extra-code','extra-data','missing-hook','changed-routine'})
        self.assertEqual(gate['binary'],get(P/'PAIR.json')['loader']['compiled_loader'])
        for k in ('code','data'):self.assertEqual(rows['candidate'][k],build[k]);self.assertNotEqual(build[k],p['pair'][k])
        self.assertEqual(rows['repeated'],rows['candidate'])
        for k in ('mixed-code','mixed-data','corrupt-data-payload'):
            r=rows[k];self.assertEqual((r['result'],r['requests']),(-22,2))
            self.assertFalse(any(r[v] for v in ('copies','exposed','published','io_writes','module_pins','random_calls')))
        self.assertEqual(rows['corrupt-data-payload']['code'],rows['candidate']['code'])
        self.assertNotIn(rows['corrupt-data-payload']['data'],[rows[k]['data'] for k in ('parent','candidate')])

    def test_actual_function_entries_and_distinct_stack_abi(self):
        d=get(D/'SCHEDULER.json')['dispatch']
        self.assertEqual(d['counts'],dict(writer=2048,congested=2048,invalid=4))
        self.assertTrue(d['self_comparison_rejected'] and d['stack_argument_checked'])
        self.assertEqual((d['cases'],d['extra_distinct_abi_cases'],d['actual_candidate_entries']),(4100,8,4108))
        self.assertEqual(d['transaction_sha256'],'c9ebdd42d3b0e7804d522305a54426b8fcd5c9ccad716b1fc703a642b7ecfee4')

    def decode(self):
        d=get(D/'DELIVERY.json');self.assertEqual(set(d['host']),{sha(canonical(v)) for v in d['host'].values()})
        return d,[dict(r,host=[d['host'][k] for k in r['host']]) for r in d['rows']]

    def test_native_radio_and_firmware_transaction_matrix(self):
        d,rows=self.decode();counts=contract['matrix'](rows)
        self.assertEqual(counts,d['frontiers']);self.assertEqual(counts,dict(normal=20,down=20,naked=4,empty=12))
        self.assertEqual((d['implementations'],len(rows),d['linux_runs_per_image']),(2,36,56))
        self.assertFalse(d['physical'] or d['drain'] or d['device_ready'])
        for k,r in d['samples'].items():
            g,s=k.split(':');row=next(x for x in rows if x['case']==[int(g),511,s,'normal',0])
            self.assertEqual(sha(canonical(r)),row['full_rv_trace'])

    def test_matched_payload_and_isolated_owner_bit(self):
        d,_=self.decode();markers=d['additional_paired_markers']
        self.assertEqual({(r['group'],r['head']) for r in markers},{(0,37),(0,511),(1,37),(1,511)})
        self.assertEqual(d['additional_linux_marker_controls'],8)
        eth=bytes.fromhex('02000000000202000000000188b5')
        for r in markers:
            self.assertEqual(r['reference_ethernet'],sha(eth+bytes(range(50))))
            self.assertEqual(r['ethernet'],sha(eth+bytes(i^0x5a for i in range(50))))
            self.assertNotEqual(r['owner_visible'],r['owner_cleared']);self.assertNotEqual(r['page'],r['reference_page'])
            self.assertEqual(r['control'][-2:],['read-owner','mt76_npu_fill_rx_queue'])

    def test_receipt_mutations_rejected(self):
        _,rows=self.decode();normal=next(r for r in rows if r['case']==[0,511,'normal','normal',0])
        busy=next(r for r in rows if r['case']==[1,511,'busy','normal',0])
        held=next(r for r in rows if r['case']==[0,511,'held','normal',0])
        for which in ('handoff','irq','dma','fence','payload','pulse','retire','held','drop'):
            with self.subTest(which=which):
                r=deepcopy(busy if which=='pulse' else held if which=='held' else normal)
                if which=='handoff':r['host'][0]['events'].remove('mt7996_mac_fill_rx')
                elif which=='irq':r['physical_irq']=True
                elif which=='dma':r['tx_token_returned']=True
                elif which=='fence':r['ordered'].remove('fence')
                elif which=='payload':r['host'][0]['status'][-1]=96
                elif which=='pulse':r['producer_writes']=[511]
                elif which=='retire':r['source_returns_first']=0
                elif which=='held':r['copies']=1
                elif which=='drop':r['host'][1]['frontier']='ieee80211_rx_list'
                with self.assertRaises(ValueError):contract['check'](r)

    def test_literal_register_scope_and_three_stock_calls(self):
        r=get(D/'REGISTERS.json')
        self.assertEqual([len(r['roots'][k]) for k in ('stock','selected','candidate')],[16,17,18])
        self.assertEqual(r['stock_and_selected_writes'],[0xac,0xbc,0x188,0x198])
        self.assertEqual(len(r['replaced_body_still_stored']),11)
        self.assertTrue(any(row['unresolved_memory_sites'] for row in r['records']))
        self.assertFalse(r['indirect_absence_proved'] or r['physical_irq'] or r['indirect_caller_absence_proved'])
        self.assertEqual(r['stock_listing_direct_callers'],[[x,'jal',0x8400f8be] for x in (0x8400a570,0x8400e6fa,0x8400e7da)])
        self.assertEqual(r['extra_direct_targets'],[])

    def test_staging_retry_and_preserved_fault_guard(self):
        d=get(D/'STAGED.json');self.assertEqual(d['owner_hart'],3);self.assertFalse(d['physical_fifo'])
        self.assertEqual(len(d['cases']),14)
        for r in d['cases']:
            h=r['head'];sc=r['scenario'];back=[(h-1)%512,h];advanced=[(h+1)%512];calls=[0x8400e6fa,0x8400e7da]
            if sc in ('retry','exhaust'):self.assertEqual(r['calls'],calls)
            if sc=='retry':self.assertEqual((r['writes'],r['copies']),(back+advanced,1))
            if sc=='exhaust':self.assertEqual((r['writes'],r['copies'],r['source_returned']),(back+back,0,True))
            if sc=='wrong-hart':self.assertEqual((r['hart'],r['fault_park'],r['source_returned'],r['writes']),(1,True,False,[]))
            if sc=='empty':self.assertEqual((r['calls'],r['writes'],r['source_returned']),([],[],False))
            self.assertTrue(all(a[1:8]==[96,0,0,0,9,71,1] for a in r['args']))

    def test_reset_uses_candidate_not_parent(self):
        b=get(D/'BOOT.json');s=get(D/'SCHEDULER.json')
        self.assertEqual(b['code'],s['build']['code']);self.assertEqual(b['raw_data'],s['build']['data'])
        self.assertEqual(b['published_data'],s['loader']['rows']['candidate']['runtime_data'])
        self.assertNotEqual(b['published_data'],b['raw_data'])
        self.assertTrue(b['experimental']);self.assertFalse(b['physical'] or b['post_load_elf_injection'] or b['synthetic_plan_or_identity'])
        self.assertEqual((b['parked'],b['setup_exchanges'],b['strict_denials'],b['admission']),([1]*8,6,3,0))
        self.assertEqual([r['hart'] for r in b['workers']],list(range(1,8)))
        self.assertEqual(b['parent_reset_receipt'],get(P/'PAIR.json')['runtime']['default_boot_receipt'])

    def test_archive_evidence_is_not_an_image(self):
        f=get(D/'FIT_INPUTS.json');p=get(P/'TX7.json')
        self.assertEqual(f['package'],f['repeated_firmware_archive']);self.assertEqual(f['extracted'],p['package']['extracted'])
        self.assertFalse(any(f[k] for k in ('full_fit_verified','candidate_packaged','radio_reopened_as_archive','physical')))


if __name__=='__main__':unittest.main()
