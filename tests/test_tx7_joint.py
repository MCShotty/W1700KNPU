"""Portable negative controls for the joint TX7 loader, IRQ and packet receipts."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace
import unittest

ROOT=Path(__file__).resolve().parents[1];CK=ROOT/'research/checkpoints'
SRC=CK/'2026-12-04-tx7-joint-irq';FW=CK/'2026-12-04-rx-order-pair'
contract=runpy.run_path(str(SRC/'joint_contract.py'));verify=runpy.run_path(str(SRC/'bundle_contract.py'))['verify']
def get(p):return json.loads(p.read_bytes())
def digest(data):return sha256(data).hexdigest()


class JointLoaderTests(unittest.TestCase):
    def test_independent_actual_loader_reproduction(self):
        d=get(SRC/'REBUILT.json');p=get(FW/'PAIR.json')
        self.assertEqual(d['source_lock'],get(FW/'TX7.json')['source_lock'])
        self.assertEqual(d['raw'],dict(zip(('CODE.bin','DATA.bin','manifest.json'),[p[k] for k in ('code','data','manifest')])))
        self.assertEqual((d['elfs'],d['cases'],d['rejected_mutants']),(23,60,8))
        self.assertEqual(d['publication']['result.json'],p['loader']['publication_receipt'])
        self.assertEqual(d['publication']['nominal/DATA-published.bin'],p['loader']['nominal']['published_data'])
        self.assertNotEqual(d['publication']['nominal/DATA-published.bin'],d['raw']['DATA.bin'])
        self.assertEqual(d['cross_pairs'],{'new-code-old-data':-22,'old-code-new-data':-22})

    def test_physical_and_logical_pins_both_required(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);raw=root/'raw';logical=root/'stable';pub=root/'published';raw.mkdir();pub.mkdir()
            pins={};symbols={str(k):f'stable/component-{k}.elf' for k in range(23)};hosts=['stable/host1','stable/host2']
            def bind(name,data):
                (raw/name).write_bytes(data);p=digest(data)
                for prefix in (raw,logical):pins[str((prefix/name).relative_to(root))]=p
                return p
            for s in (*symbols.values(),*hosts):bind(Path(s).name,s.encode())
            pair=dict(manifest=bind('manifest.json',json.dumps(dict(symbol_files=symbols,host_files=hosts)).encode()),
                      code=bind('CODE.bin',b'code'),data=bind('DATA.bin',b'raw-data'))
            for fn,data in (('CODE-copied.bin',b'code'),('DATA-published.bin',b'planned-data')):
                (pub/fn).write_bytes(data);pins['published/'+fn]=digest(data)
            pair['loader']=dict(nominal=dict(copied_code=pair['code'],published_data=digest(b'planned-data')))
            self.assertEqual(verify(pins,root,raw,logical,pub,pair)['aliased_files'],28)
            for key in ('stable/component-4.elf','raw/component-4.elf','stable/host2','published/DATA-published.bin'):
                with self.subTest(key=key),self.assertRaises(ValueError):
                    verify({k:v for k,v in pins.items() if k!=key},root,raw,logical,pub,pair)
            (pub/'DATA-published.bin').write_bytes(b'raw-data')
            with self.assertRaises(ValueError):verify(pins,root,raw,logical,pub,pair)

    def test_no_unsealed_probe_executes(self):
        driver=runpy.run_path(str(SRC/'packet_driver.py'))['exercise']
        for bad in ('changed-content','missing-member'):
            with self.subTest(bad=bad),tempfile.TemporaryDirectory() as td:
                root=Path(td);out=root/'out';out.mkdir();stage=root/'packet-suite-01';stage.mkdir()
                sentinel=root/'ran';pins={}
                for n in ('probe.py','irq_window.py','burst.py'):
                    code=(f"from pathlib import Path\nPath({str(sentinel)!r}).touch()\n").encode() if n=='probe.py' else b'pass\n'
                    (stage/n).write_bytes(code);pins[n]=digest(code)
                if bad=='missing-member':del pins['burst.py']
                else:(stage/'irq_window.py').write_bytes(b'#changed\n')
                stage.with_suffix('.json').write_text(json.dumps(pins))
                with self.assertRaises(ValueError):driver(SimpleNamespace(trial=root,out=out))
                self.assertFalse(sentinel.exists() or (out/'suite.json').exists())

    def test_matching_replaced_marker_is_not_an_approved_suite(self):
        reviewed={n:digest((SRC/n).read_bytes()) for n in ('probe.py','irq_window.py','burst.py')}
        contract['suite'](reviewed,[reviewed]);altered=dict(reviewed);altered['probe.py']=digest(b'pass\n')
        with self.assertRaises(ValueError):contract['suite'](altered,[reviewed])

    def test_kernel_and_retail_irq_namespaces(self):
        r=get(SRC/'IRQ_ROUTE.json');p=r['provider'];s=r['retail_driver']
        self.assertEqual(p['indices'],list(range(9,15)));self.assertEqual(s['platform'][-6:],[['irq',n] for n in range(6)])
        self.assertEqual(s['lookups'],p['virqs']);self.assertNotEqual(s['registered'][0][0],150)
        self.assertEqual([v[2] for v in s['registered']],['rxdone0','rxdone1'])
        self.assertEqual(s['register_writes'],[[0x34,1<<16],[0x38,1<<17],[0x30,1<<16],[0x30,1<<17]])
        for k,v in enumerate(r['rx']):
            for tree,pos in (('retail',v['retail_dt_index']),('selected',v['selected_dt_index'])):
                entry=r[tree]['entries'][pos]
                self.assertEqual((entry['cells'],entry['rc'],entry['hwirq'],entry['trigger']),([0,118+k,4],0,150+k,4))
            self.assertEqual(v['alternate_virq'],p['registrations'][k][0])
        self.assertEqual([x['rc'] for x in r['negative']],[-22,-22]);self.assertTrue(all(x['outputs_unchanged'] for x in r['negative']))
        self.assertEqual(r['mixed_layout'],dict(selected_indices=[9,10],retail_hwirqs=[145,149],board_run=False))
        self.assertFalse(r['physical'] or r['wire_delivery_observed'] or r['drain'])

    def test_irq_join_mutations(self):
        smoke=get(SRC/'SMOKE.json');case=smoke['cases'][1];self.assertEqual(smoke['source'],digest((SRC/'irq_window.py').read_bytes()))
        self.assertEqual(case['late_poll']['returns'],[['mt76_npu_rx_poll',-108],['mt7996_rx_poll_complete',-108]])
        regs=[[70,10,20],[71,10,30]]
        j=dict(mode='held1',registered=regs,retained=True,physical=False,status=341,joins=case['joins'],frames=case['frames'],
               window=case['events'],late=dict(native=contract['KICKS'],bar=[],provider=[],queue_unlocked=True,
               tail=contract['TAIL'],first_doorbell=False,poll=['mt76_npu_io_admit','modeled-completion','mt7996_rx_poll_complete','mt76_npu_rearm_irq']))
        check=lambda data:contract['joint']('held1',data,smoke,regs)
        check(j)
        for mutation in ('early-return','no-grace','late-write','unqueued','false-physical'):
            data=deepcopy(j)
            if mutation=='early-return':data['window'].remove(['irq-return',71]);data['window'].insert(0,['irq-return',71])
            elif mutation=='no-grace':data['joins'].pop()
            elif mutation=='late-write':data['late']['provider'].append(['regmap_write',0x30d034])
            elif mutation=='unqueued':data['late']['poll']=[]
            else:data['physical']=True
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):check(data)

    def test_joined_boot_and_all_seven_schedules(self):
        d=get(SRC/'JOINT.json');smoke=get(SRC/'SMOKE.json');built=get(SRC/'REBUILT.json')
        self.assertEqual((d['requests'],d['hardware_messages'],d['hardware_return']),(339,38,0))
        self.assertEqual(d['constructor'],d['boot']['constructor'])
        self.assertEqual(d['boot']['selected']['loader'],built['publication']['result.json'])
        self.assertEqual(d['boot']['selected']['published_data'],built['publication']['nominal/DATA-published.bin'])
        self.assertEqual(d['source_lock'],built['source_lock'])
        self.assertEqual([x['mode'] for x in d['attempts'] if x['status']==0],list(contract['MODES']))
        self.assertTrue(all(x['revision']==1 and x['status']==0 for x in d['attempts']))
        self.assertEqual(len(d['modes']),7)
        review={n:digest((SRC/n).read_bytes()) for n in ('burst.py','probe.py','irq_window.py')}
        for a in d['attempts']:contract['suite'](a['files'],[review])
        for name,m in d['modes'].items():
            with self.subTest(mode=name):
                contract['joint'](name,m['joint'],smoke,d['boot']['selected']['registrations'])
                self.assertEqual([m['second_status'][k] for k in ('wire','parked','ready','drained','released','armed')],[341,255,0,0,0,0])
                self.assertEqual((m['hold']['token'],m['hold']['admission'],m['hold']['retained']),(8192,-108,True))
        self.assertFalse(d['physical'] or d['packet_retired'] or d['device_irq'] or d['current_radio_ready'])

    def test_first_doorbell_requires_matching_owner_and_no_attempted_write(self):
        d=get(SRC/'JOINT.json');data=d['first_doorbell'];addr=d['packet']['provider_index_register']+8
        def check(x):contract['burst'](x,d['packet'],d['modes']['first']['joint']['joins'])
        check(data)
        for change in ('zero-write','missing-positive','different-token-owner','different-frame','reclaimed'):
            x=deepcopy(data)
            if change=='zero-write':x['stopped']['provider_writes'].append([addr,0])
            elif change=='missing-positive':x['active']['provider_writes']=[]
            elif change=='different-token-owner':x['stopped']['owner']['txwi']+=64
            elif change=='different-frame':x['stopped']['stack']='a'*64
            else:x['stopped']['retired']=True
            msg='Wrong native first publication: active' if change=='missing-positive' else '.+'
            with self.subTest(change=change),self.assertRaisesRegex(ValueError,msg):check(x)
