"""Host publication ordering is not a hardware retirement witness."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import struct
import unittest

ROOT=Path(__file__).resolve().parents[1]
D=ROOT/'research/checkpoints/2026-12-04-tx6p4-pending-stop'
P=D.parent/'2026-12-04-tx6p3-activation'
PATCH='package/kernel/mt76/patches/907-w1700k-join-checked-npu-publishers.patch'
spec=importlib.util.spec_from_file_location('hold_contract',D/'hold_contract.py')
check=importlib.util.module_from_spec(spec);spec.loader.exec_module(check)


def get(d,n):return json.loads((d/n).read_bytes())


class PublicationTests(unittest.TestCase):
    def test_package_changes_core_only(self):
        s=get(D,'TX6P5.json');prev=get(P,'TX6P4.json');pkg=s['packages'];m=s['module']
        lock=get(ROOT/'firmware','source-lock.json');files={r['path']:r['sha256'] for r in lock['openwrt']['changed_files']}
        self.assertEqual(files[PATCH],m['patch'])
        self.assertEqual(m['patch'],sha256((ROOT/'firmware/overlay/openwrt'/PATCH).read_bytes()).hexdigest())
        self.assertEqual((s['parent_lock'],pkg['parent']),(prev['source_lock'],prev['packages']['candidate']))
        self.assertEqual((m['objects'],m['unchanged']),(['./dma.o','./npu.o'],15))
        a,b=pkg['parent'],pkg['candidate']
        self.assertTrue(pkg['rebuild_equal'] and m['repeat'] and b['version'].endswith('-r7'))
        self.assertEqual((a['installed'],a['depends']),(b['installed'],b['depends']))
        self.assertNotEqual(a['adjacent']['kmod-mt76-core']['installed'],b['adjacent']['kmod-mt76-core']['installed'])
        self.assertEqual((b['adjacent']['kmod-mt76-core']['module'],a['adjacent']['kmod-mt76-core']['module']),(m['module'],m['parent']))
        for k in ('installed','module','depends'):
            self.assertEqual(a['adjacent']['kmod-mt76-connac'][k],b['adjacent']['kmod-mt76-connac'][k])
        self.assertEqual((s['export']['openwrt']['checked_paths'],s['export']['component_installs']),(121,31))
        self.assertTrue(s['firmware_pair_unchanged'] and not s['physical'] and not s['full_fit'])
        off=get(D,'NPU_OFF.json')
        self.assertEqual((off['npu_undefined'],off['undefined_equal'],off['undefined_count']),([],True,48))

    def test_split_burst_and_uncertain_doorbell(self):
        d=get(D,'KICKS.json');a,b=d['parent'],d['candidate']
        self.assertEqual(d['build'],get(D,'TX6P5.json')['module'])
        self.assertEqual((len(a),len(b)),(6,11))
        self.assertEqual((a['stopped']['producer'],len(a['stopped']['writes']),a['stopped']['admission']),(1,2,-108))
        for k in ('stopped','close','missing','mask-error','partial','unregistered'):
            self.assertEqual((b[k]['writes'],b[k]['producer'],b[k]['retired']),([],0,False))
        for k,seen in [('lost-write',0),('ambiguous-write',1)]:
            self.assertEqual((len(a[k]['writes']),len(b[k]['writes']),b[k]['producer'],b[k]['error'],b[k]['admission']),(2,1,seen,-5,-5))
        self.assertEqual(b['active']['writes'],a['active']['writes']);self.assertEqual(b['unmarked']['writes'],a['unmarked']['writes'])
        self.assertEqual(b['wm']['bar'],a['wm']['bar']);self.assertEqual(b['wm']['writes'],[])
        for k,lines in [('stopped',[70,71]),('mask-error',[70,71]),('partial',[70]),('unregistered',[])]:
            self.assertEqual([v for v in b[k]['events'] if v[0].startswith('synchronize')],
                             [['synchronize_irq',n] for n in lines]+[['synchronize_rcu']])

    def test_normal_enqueues_and_join_interleavings(self):
        d=get(D,'ENQUEUES.json');s=get(D,'TX6P5.json');j=get(D,'JOINS.json')
        self.assertEqual((d['candidate'],d['parent']),(s['module']['module'],s['module']['parent']))
        self.assertTrue(d['identical'] and d['modeled_idr'] and not d['physical'])
        self.assertEqual(len(d['rows']),12)
        for g in (0,1):
            rows=[v for v in d['rows'] if v['group']==g]
            self.assertEqual({v['length'] for v in rows if v['checked']},{33,96,1500,4096,7935})
            for v in rows:
                self.assertEqual((v['slot'],v['head_after'],sum(v['segments']),v['token']),
                                 ((1023,511)[g],0,v['length'],8192 if v['checked'] else 257))
                self.assertEqual((v['published_length'],v['full_map_length']),(v['length'],v['length']))
        self.assertEqual((j['passed'],len(j['outcomes']),len(set(j['rejected_mutants']))),(24,3,6))
        self.assertFalse(j['device_drain'])

    def test_four_real_r6_holds_are_not_a_full_r7_replay(self):
        d=get(D,'PENDING.json');s=get(D,'TX6P5.json');prev=get(P,'CURRENT.json')
        self.assertEqual((d['source_lock'],d['radio'],d['wire'],d['tail']),(s['parent_lock'],s['packages']['parent']['module'],prev['wire'],prev['tail']))
        self.assertEqual((d['requests'],d['hardware_messages'],d['irqs'],d['original_radio_pci_at_mcu']),(339,38,[70,71],True))
        self.assertEqual(d['packet'],prev['packet']);self.assertEqual(d['first_status'],prev['status'])
        self.assertEqual([v['mode'] for v in d['attempts'] if v['status']==0],['forced','l1','busy','irq'])
        self.assertEqual(set(d['modes']),set(check.MODES))
        for k,v in d['modes'].items():check.validate(k,v,d['packet'])
        h=d['modes']['irq']
        for field,value in [('late_status',0),('txfree',True),('parked',0),('drained',1),('rc',0),('consumer',1),('irq_events',h['irq_events'][:-1]),
                            ('irq_events',[x for x in h['irq_events'] if x[:3]!=['w1c',check.STATUS,1<<16]]),
                            ('irq_events',[h['irq_events'][1],h['irq_events'][0],*h['irq_events'][2:]]),
                            ('irq_events',[x for x in h['irq_events'] if x!=['read',check.STATUS,1<<17]]),
                            ('actions',h['actions'][1:]),('writes',h['writes'][:1])]:
            bad=deepcopy(h);bad[field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):check.validate('irq',bad,d['packet'])

    def test_second_status_must_echo_entire_same_session(self):
        req=[63,0,0x3243514e,2,80,3,1,127,37,*[0]*7,334,41,42,0]
        ans=req.copy();ans[2]=0x3252514e;ans[9:16]=[0,39,255,0,0,0,0]
        encode=lambda msg:struct.pack('<20I',*msg).hex()
        before=[340,encode(req),7,encode(ans)];req[16]=ans[16]=335
        after=[341,encode(req),7,encode(ans)]
        self.assertEqual(check.second_status(before,after),get(D,'PENDING.json')['modes']['forced']['status'])
        for ix in (1,3):
            for i in range(20):
                msg=(req if ix==1 else ans).copy();msg[i]^=1;bad=after.copy();bad[ix]=encode(msg)
                with self.subTest(frame=ix,word=i),self.assertRaises(ValueError):check.second_status(before,bad)

    def test_native_index_pulse_including_wrap_is_not_irq_causality(self):
        d=get(D,'RX_PUBLICATION.json');rows=d['cases'];self.assertEqual(len(rows),32)
        self.assertFalse(d['drain_witness'] or d['irq_causality_observed'])
        self.assertEqual((d['entry'],d['bytes'],d['writer']),(0x8400f8be,500,0x8400f528))
        seen=set()
        for v in rows:
            g,h,b,r=(v[k] for k in ('group','head','busy','reloaded'));seen.add((g,h,b,r))
            self.assertEqual((v['lookahead'],v['writer_entry'],v['returned']),((h+2)%512,not b,-1 if b else None))
            self.assertFalse(v['descriptor_changed'] or v['status_accessed'])
            writes=[[addr,val] for _,op,addr,val in v['registers'] if op=='write']
            self.assertEqual(writes,[[0x1ec0d188+16*g,index] for index in ((h-1)%512,h)] if b else [])
        self.assertEqual(len(seen),32)

    def test_original_rx_copy_completes_before_ownership_and_index(self):
        pub=get(D,'RX_PUBLICATION.json');rx=get(D,'RX_COPY.json')
        self.assertEqual((rx['selected'],rx['body'],rx['writer']),(pub['selected'],pub['body'],pub['writer']))
        self.assertTrue(rx['modeled_copy_engine'] and not rx['device_irq_observed'] and not rx['drain_witness'])
        seen=set()
        for v in rx['cases']:
            seen.add((v['group'],v['head'],v['early_done']))
            self.assertEqual(v['held_before_visible'],v['early_done'])
            self.assertEqual((v['copy']['launches'],v['copy']['copies'],v['copy']['post_done_reads']),(1,1,5))
            self.assertEqual((v['next'],v['owner']),((v['head']+1)%512,(96<<15)|(96<<1)|1))
            self.assertEqual(v['publication'],['extra','info','owner','index'])
            self.assertEqual([r[2] for r in v['order']],[0x42,0x10011,v['owner'],v['next']])
            self.assertEqual(v['copy']['writes'][-1],['0x204','0x8'])
        self.assertEqual(len(seen),8)

    def test_experimental_fence_edges_are_independently_necessary_in_model(self):
        order=get(D,'RX_ORDER.json');rows=order['cases']
        self.assertEqual((order['site'],order['sidecar_bytes'],order['congestion_comparisons']),(0x8400f5fe,16,8))
        self.assertTrue(order['memory_projection_only'] and not order['installed'] and not order['drain_witness'])
        self.assertEqual(order['source'],sha256((D/'rx_publish_order.S').read_bytes()).hexdigest())
        self.assertEqual(order['selected'],get(D,'RX_COPY.json')['selected'])
        self.assertEqual(rows[0]['image'],order['selected']);self.assertEqual(len({v['image'] for v in rows}),4)
        for mask,v in enumerate(rows):
            self.assertEqual((v['mask'],v['native'],v['matches_selected']),(mask,8,True))
            self.assertEqual(v['trace'],['extra','info']+(['fence'] if mask&1 else [])+['owner']+(['fence'] if mask&2 else [])+['index'])
            for m in v['litmus']:
                forbidden=not m['fresh'] and bool(mask & (1 if m['edge']=='Meta' else 2))
                self.assertEqual((m['observation'],m['positive']==0),('Never' if forbidden else 'Sometimes',forbidden))
