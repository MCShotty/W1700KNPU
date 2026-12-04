"""The checked radio may stop fetching; neither inactivity nor STATUS releases a shared owner."""
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import struct
import unittest

ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/'research/checkpoints/2026-12-04-tx6p3-activation'
PRE=SRC.parent/'2026-12-04-pcie-tail-credits'
PATCH='package/kernel/mt76/patches/906-w1700k-quiesce-checked-radio-dma.patch'


def get(p):return json.loads(p.read_bytes())


class RadioHoldTests(unittest.TestCase):
    def test_selected_package_and_firmware(self):
        p=get(SRC/'TX6P4.json');old=get(PRE/'TX6P3.json');lock=get(ROOT/'firmware/source-lock.json')
        files={r['path']:r['sha256'] for r in lock['openwrt']['changed_files']}
        self.assertEqual(files[PATCH],p['module']['patch'])
        self.assertEqual(files[PATCH],sha256((ROOT/'firmware/overlay/openwrt'/PATCH).read_bytes()).hexdigest())
        self.assertEqual(p['parent_lock'],old['source_lock'])
        self.assertEqual(p['packages']['parent'],old['packages']['candidate'])
        self.assertEqual(p['packages']['candidate']['module'],p['module']['module'])
        self.assertEqual(p['module']['objects'],['mt7996/dma.o','mt7996/mac.o','mt7996/npu.o'])
        self.assertEqual(p['packages']['parent']['depends'],p['packages']['candidate']['depends'])
        self.assertTrue(p['packages']['candidate']['version'].endswith('-r6') and p['packages']['rebuild_equal'])
        self.assertTrue(p['firmware_pair_unchanged'] and not p['full_fit'] and not p['physical'])

    def test_radio_stop_is_scoped_and_never_authorizes_reclamation(self):
        result=get(SRC/'RADIO.json');a=result['parent'];b=result['candidate']
        self.assertEqual(result['build']['module'],get(SRC/'TX6P4.json')['module']['module'])
        self.assertEqual((a['active']['rc'],a['active']['writes']),(-95,[]))
        self.assertEqual((a['detached-stop']['rc'],b['detached-stop']['rc']),(0,-19))
        self.assertEqual(b['ordinary']['frontier'],a['ordinary']['frontier'])
        self.assertEqual((a['work-active']['rc'],b['work-active']['rc']),(-22,-22))
        self.assertTrue(b['work-active']['repeat_held'] and 'mt7996_dma_hold_npu' in b['work-active']['work_path'])
        for k in ('active','l1','work-active','busy','work-busy','clears-busy'):
            self.assertEqual(b[k]['writes'],[[o,x&~5] for o,x in zip((0xd4208,0xd8208),b[k]['config_before'])])
            self.assertTrue(b[k]['token_tree_unchanged'] and not b[k]['physical_drain'])
        self.assertEqual(b['single']['read_counts']['0xd8208'],0)
        self.assertEqual((b['work-busy']['rc'],b['work-busy']['delay_calls']),(-110,101))
        self.assertEqual((b['clears-busy']['rc'],b['clears-busy']['delay_calls']),(-95,6))
        for k,err in [('lost-hif',-19),('mask-fail',-5),('work-detached',-19),('other-rro',-95)]:
            self.assertEqual((b[k]['rc'],b[k]['writes']),(err,[]))
        self.assertEqual((b['stuck-enable']['rc'],b['late-link']['rc']),(-5,-19))
        self.assertEqual(b['late-link']['writes'],[[0xd4208,b['late-link']['config_before'][0]&~5]])
        self.assertEqual((b['lost-readback']['rc'],len(b['lost-readback']['writes'])),(-19,2))

    def test_stock_resource_is_a_mapping_not_a_drain(self):
        x=get(SRC/'COPY.json');b=x['stock_board'];modules=x['modules']
        self.assertEqual((b['fit'],b['dtb_image'],b['physical'],b['bytes']),('conf@1','fdt@1',0x1fb30000,0x2b0))
        self.assertEqual((modules['module_count'],len(modules['names_checked']),modules['matched_undefined']),(134,14,[]))
        self.assertEqual([q['rc'] for q in x['probe']],[0,-22,-12,-16])
        for q in x['probe'][0]['channels']:
            self.assertEqual(q['physical_control'],b['physical']+16*q['channel']+8)
            self.assertGreater(q['busy_reads'],50);self.assertEqual(q['idle_reads'],1)
        self.assertFalse(x['all_writers_excluded'] or x['drain_recorded'] or x['board_contact'])

    def test_actual_full_r5_status_is_not_r6_recovery(self):
        d=get(SRC/'CURRENT.json');prev=get(PRE/'COMPOSITE.json');selected=get(SRC/'TX6P4.json')
        self.assertEqual((d['radio'],d['source_lock']),(selected['module']['parent'],selected['parent_lock']))
        self.assertNotEqual(d['radio'],selected['module']['module'])
        self.assertEqual((d['requests'],d['hardware_messages'],d['hardware_return'],d['irqs']),(339,38,0,[70,71]))
        self.assertTrue(d['full_module'] and d['rro_repeat'] and d['original_radio_pci_at_mcu'])
        self.assertEqual((d['wire'],d['packet'],d['pending_stop']),(prev['wire_sha256'],prev['packet'],prev['stop_pending']))
        s=d['status']
        self.assertEqual((s['wire'],s['sequence'],s['generation'],s['parked'],s['token']),(340,334,1,255,8192))
        self.assertEqual((s['ready'],s['released'],s['armed'],s['drained']),(0,0,0,0))
        self.assertTrue(s['retained'] and not s['reclaim'] and not d['physical'])

    def test_status_requires_the_matching_session_and_unreleased_owner(self):
        spec=importlib.util.spec_from_file_location('r5_status_check',SRC/'status_wire.py')
        mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
        enc=lambda x:struct.pack('<20I',*x).hex()
        req=[63,0,0x3243514e,2,80,3,1,111,222,*[0]*7,334,123,234,0]
        prev=req.copy();prev[16]=25
        last=[0]*20;last[6]=333
        rows=[[i,'',7,''] for i in range(1,340)];rows[30]=[31,enc(prev),7,''];rows[-1]=[339,enc(last),7,'']
        reply=req.copy();reply[2]=0x3252514e;reply[9:16]=[0,0x27,255,0,0,0,0]
        def check(a,b,flags=7):return mod.verify_status(rows,rows+[[340,enc(a),flags,enc(b)]])
        self.assertFalse(check(req,reply)['reclaim'])
        for i in (2,5,6,7,8,10,11,12,13,14,15,16,17,18):
            q=reply.copy();q[i]^=1
            with self.subTest(reply=i),self.assertRaises(ValueError):check(req,q)
        for i in (7,8,16,17,18):
            a=req.copy();b=reply.copy();a[i]^=1;b[i]^=1
            with self.subTest(request=i),self.assertRaises(ValueError):check(a,b)
        with self.assertRaises(ValueError):check(req,reply,1)
