"""The selected RX-order pair reaches Linux and RV32 without claiming device IRQ or DMA retirement."""
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1];D=ROOT/'research/checkpoints/2026-12-04-rx-order-pair'
PRE=D.parent/'2026-12-04-tx6p4-pending-stop'
def get(p):return json.loads(p.read_bytes())
def sha(b):return sha256(b).hexdigest()


class RxPairTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.proof=get(D/'PAIR.json');cls.release=get(D/'TX7.json')
        spec=importlib.util.spec_from_file_location('tx7_loader_check',D/'loader_check.py')
        cls.loader=importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules),patch.object(sys,'path',[str(D),*sys.path]):spec.loader.exec_module(cls.loader)

    def test_new_profile_keeps_loader_and_prior_components(self):
        p=self.proof;old=get(PRE/'RX_ORDER.json')
        self.assertEqual((p['parent_code'],p['code']),(old['selected'],old['cases'][3]['image']))
        self.assertEqual((p['hook']['site'],p['hook']['rd'],p['hook']['target']),(old['site'],0,old['sidecar']))
        self.assertEqual((p['component'],p['section']['section'],p['section']['flags'],p['section']['zero_fill']),
                         ('rx-publish','.rx_publish',6,False))
        self.assertEqual((p['changed_code_bytes'],p['changed_data_bytes'],p['components']-p['old_components'],p['hook_count']),(18,32,1,173))
        self.assertEqual((p['profile'],p['loader_abi'],p['section']['end']-p['section']['start']),('mt7996-native-cold-v3',2,16))
        self.assertTrue(p['repeat_equal']);self.assertEqual(p['reviewed_bytes_sha256'],p['section']['sha256'])
        self.assertEqual(set(p['production_sources']),{'firmware/npu/rx-publish.S','firmware/npu/rx-publish.ld'})
        for src,pin in p['production_sources'].items():self.assertEqual(sha((ROOT/src).read_bytes()),pin)
        errors=p['negative_profiles']
        for k in ('missing-first-fence','missing-second-fence','wrong-continuation'):self.assertEqual(errors[k],'rx-publish-readback')
        for k in ('omitted-feature','missing-hook','downgraded-profile'):self.assertEqual(errors[k],'incomplete-hook-set')
        self.assertEqual(errors['missing-component'],'incomplete-components')
        self.assertEqual(errors['wrong-symbol'],'wrong-rx-publish-hook')
        self.assertEqual(errors['wrong-return'],'hook-link-register')
        self.assertEqual(errors['writable-text'],errors['truncated-section'])

    def test_nominal_requires_exact_runtime_changes_not_a_raw_data_clone(self):
        c=bytearray(0x54100);off=0x6400
        struct.pack_into('<8I',c,0x3f000,0x32504e57,2,32,0x7996,off,128,1,0)
        raw=bytearray(off+128);struct.pack_into('<16I',raw,off,0x32504e57,2,128,0x7996,1,0x84000000,len(c),len(raw),
                0x3e900000,0x6300,0x6380,20,0x63a0,8,256,off)
        raw[off+64:off+96]=sha256(c).digest();raw[off+96:]=sha256(raw[:off]).digest()
        live=bytearray(raw);struct.pack_into('<12I',live,0x6300,*self.loader.PLAN);struct.pack_into('<Q',live,0x63a0,self.loader.BOOT)
        check=self.loader.nominal(c,raw,c,live);self.assertNotEqual(check['raw_payload'],check['runtime_payload'])
        for i in (0,0x62ff,0x6300,0x632f,0x6330,0x6380,0x6393,0x63a0,0x63a7,off+64):
            wrong=bytearray(live);wrong[i]^=1
            with self.subTest(offset=i),self.assertRaises(ValueError):self.loader.nominal(c,raw,c,wrong)
        with self.assertRaises(ValueError):self.loader.nominal(c,raw,c,raw)
        bad=bytearray(c);bad[0x5402c]^=1
        with self.assertRaises(ValueError):self.loader.nominal(c,raw,bad,live)

    def test_linux_loader_and_raw_reset_share_copied_bytes(self):
        p=self.proof;l=p['loader'];boot=p['runtime'];nom=l['nominal']
        self.assertEqual((l['cases'],l['readback_faults'],len(l['rejected_mutants'])),(60,19,8))
        self.assertEqual((nom['copied_code'],nom['published_data']),(p['code'],p['published_rx']['published_data']))
        self.assertEqual(nom['plan'],list(self.loader.PLAN));self.assertEqual(nom['boot_identity'],self.loader.BOOT)
        self.assertNotEqual(nom['published_data'],p['data']);self.assertTrue(l['second_nominal_checked'])
        for name,row in l['cross_revision'].items():
            self.assertEqual((row['requests'],row['result'],row['copies'],row['io_writes'],row['exposed']),(2,-22,0,0,False))
            self.assertEqual((row['input_code'],row['input_data']),(p['code'],p['parent_data']) if name.startswith('new-code') else (p['parent_code'],p['data']))
        self.assertEqual((boot['early_version'],boot['worker_entries'],boot['parked'],boot['image_groups'],boot['strict_denials']),
                         (0x457,7,[1]*8,25,3))
        self.assertTrue(boot['same_non_input_boot_result'] and boot['raw_reset'] and boot['default_reset_equal'])
        self.assertEqual(boot['identical_independent_loader_runs'],3)
        self.assertEqual(boot['selected_lock'],self.release['source_lock']);self.assertTrue(boot['native_override_reproduces_parent'])
        self.assertEqual(boot['selection_rejections'],{'provisioned-data':'Selected raw CODE/DATA pin mismatch',
                                                      'native-profile':'Unexpected selected RX or startup profile'})
        self.assertFalse(boot['synthetic_plan_identity_writes'] or boot['post_load_elf_injection'] or boot['physical'])

    def test_selected_receipt_checks_profiles_and_both_unprovisioned_inputs(self):
        c,d=b'test code',b'test raw DATA';v3='mt7996-native-cold-v3'
        lock=dict(checked_npu_pair={'code':sha(c),'data':sha(d)},checked_npu_startup='park-before-rings-v1',checked_npu_rx_publish='owner-fences-v1')
        raw=json.dumps(lock).encode();pin=sha(raw);check=self.loader.selected_pair
        self.assertEqual(check(c,d,v3,raw,raw,pin),pin)
        for k in ('checked_npu_startup','checked_npu_rx_publish'):
            alt=json.dumps(lock|{k:'native'}).encode()
            with self.subTest(k=k),self.assertRaisesRegex(ValueError,'profile'):check(c,d,v3,alt,alt,sha(alt))
        with self.assertRaisesRegex(ValueError,'profile'):check(c,d,'mt7996-native-cold-v2',raw,raw,pin)
        for code,data in ((b'old',d),(c,b'published DATA')):
            with self.assertRaisesRegex(ValueError,'raw CODE/DATA'):check(code,data,v3,raw,raw,pin)
        with self.assertRaisesRegex(ValueError,'Different source lock'):check(c,d,v3,raw+b' ',raw,pin)
        with self.assertRaisesRegex(ValueError,'Unrecognized'):check(c,d,v3,raw,raw,'0'*64)

    def test_exact_producer_slots_feed_both_native_consumers(self):
        p=self.proof;x=p['published_rx'];rows=x['kernel_consumer'];old=get(PRE/'TX6P5.json')
        self.assertEqual(p['linux_modules'],{'core':old['module']['module'],'radio':old['packages']['candidate']['module']})
        self.assertFalse(x['physical'] or x['drain_witness'])
        self.assertEqual((x['selection_checks'],x['congested'],len(x['writer']),len(rows)),(32,16,8,36))
        for v in x['writer']:
            self.assertEqual(v['publication'],['extra','info','fence','owner','fence','index'])
            self.assertEqual((v['copy']['copies'],v['held_before_visible']),(1,v['early_done']))
        for q in (19,20):
            for head in (37,511):
                select=[v for v in rows if v['head']==head and v['qid']==q]
                self.assertEqual(sorted(v['phase'] for v in select),['early-done','metadata-only','metadata-only','owner-visible','owner-visible',
                            'posted','posted','published','published'])
                self.assertEqual(len({v['descriptor'] for v in select if v['phase'] in ('early-done','posted')}),1)
                self.assertEqual(len({v['descriptor'] for v in select if v['phase'] in ('owner-visible','published')}),1)
                self.assertEqual(len({v['page'] for v in select if v['phase'] in ('metadata-only','owner-visible','published')}),1)
                for v in select:
                    good=v['phase'] in ('owner-visible','published')
                    self.assertEqual((v['consumer'],v['queued']),((head+1)%512,0) if good else (head,1))
                    self.assertEqual(v['cursor'],(head+1)%512 if v['phase']=='published' else head)
                    self.assertEqual(v['order'],['owner','dmb oshld','info','dma sync','build skb','skb length','queue tail','consumer','rx_skb']
                                     if good else ['owner','refill entry'])
                    self.assertFalse(v['irq_injected'])

    def test_normal_solver_upgrade_pins_the_complete_bundle(self):
        r=self.release;p=self.proof;s=r['solver'];k=r['package'];old=get(PRE/'TX6P5.json')
        self.assertEqual(r['parent_lock'],old['source_lock']);self.assertEqual(r['pair'],{'code':p['code'],'data':p['data']})
        self.assertEqual(r['manifest'],p['manifest']);self.assertEqual((s['previous'],s['selected']),('20261124_p4-r2','20261124_p4-r3'))
        self.assertEqual(s['upgraded_files'],[p['code'],p['data'],p['manifest']]);self.assertEqual(s['selected_archive'],k['archive_sha256'])
        self.assertTrue(r['repeated_archive'] and r['parent_refused_by_new_lock'] and k['missing_data_refused'] and r['mt76_unchanged'])
        self.assertEqual((r['export']['openwrt']['checked_paths'],r['export']['luci']['checked_paths'],r['export']['component_installs']),(121,5,31))
        self.assertFalse(r['full_fit'] or r['physical'] or s['installed_on_router'] or s['scripts_executed'])
        lock=get(ROOT/'firmware/source-lock.json')
        if lock['snapshot']==r['release']:
            self.assertEqual((r['source_lock'],r['pair'],lock['checked_npu_rx_publish']),
                             (sha((ROOT/'firmware/source-lock.json').read_bytes()),lock['checked_npu_pair'],'owner-fences-v1'))
