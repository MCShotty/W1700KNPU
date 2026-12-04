"""Portable evidence contracts for cold startup, Linux ring publication, and the stopped epoch."""
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
D = ROOT / 'research/checkpoints/2026-12-04-npu-cold-admission'
FW = ROOT / 'firmware/npu/cold-prefix'


def read(path):
    return json.loads(path.read_bytes())


def report(name):
    return read(D / (name + '.json'))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ColdAdmission(unittest.TestCase):
    def test_firmware_sources_and_unchanged_gate(self):
        p = report('COLD_PAIR')
        b, raw = p['build'], report('RAW')['evidence']
        parent = read(D.with_name('2026-12-04-primary-rx-workers') / 'PRIMARY_PAIR.json')['build']
        self.assertEqual((b['parent_code'], b['parent_data']), (parent['code'], parent['data']))
        self.assertEqual(b['source'], {f.name: digest(f) for f in FW.iterdir() if f.is_file()})
        self.assertEqual(b['production_lock_sha256'], digest(ROOT / 'firmware/source-lock.json'))
        self.assertEqual((b['public'], b['site'], b['entry'], b['rejoin'], b['gate']),
                         (0x8400e330, 0x8400e336, 0x84055600, 0x8400e37a, 0x84047000))
        self.assertEqual((b['body_bytes'], b['sizes']), (194, {'w17_enter': 16, 'w17_setup_prefix': 178}))
        self.assertEqual((raw['section_sha256'], raw['elf_sha256'], raw['detour']),
                         (b['body_sha256'], b['elf'], b['hook']))
        self.assertFalse(b['production_selected'] or p['hardware'] or p['installable'])

    def test_loader_and_negative_controls(self):
        p = report('COLD_PAIR')
        rows = p['loader']['rows']
        c = rows['candidate']
        self.assertEqual(c, rows['repeated'])
        self.assertEqual((c['copied'], c['data'], c['copies'], c['result']),
                         (p['build']['code'], p['build']['data'], 2, 0))
        self.assertTrue(c['checked_pair'] and c['published'] and c['exposed'])
        self.assertNotEqual(c['data'], c['runtime_data'])
        bad = [rows[k] for k in ('mixed-code', 'mixed-data', 'corrupt-data-payload')] + list(p['primary_cross'].values())
        self.assertEqual(len(bad), 5)
        for r in bad:
            self.assertEqual((r['result'], r['requests']), (-22, 2))
            self.assertFalse(any(r[k] for k in ('copies', 'exposed', 'published', 'io_reads', 'io_writes', 'module_pins', 'random_calls')))

    def test_helper_differential_and_natural_reset(self):
        cases = report('PREFIX')['evidence']['cases']
        self.assertEqual(set(cases), {'both-found', 'both-missing', 'tx0-missing', 'tx1-missing'})
        for rows in cases.values():
            self.assertEqual([x['variant'] for x in rows], ['selected', 'primary', 'cold'])
            for x in rows:
                for k in ('gate_entry_abi', 'final_a0', 'final_words', 'caller_abi', 'frame_at_stop'):
                    self.assertEqual(x[k], rows[0][k])
                self.assertEqual(x['gate_site_abi']['saved'], rows[0]['gate_site_abi']['saved'])
                self.assertEqual(x['gate_site_abi']['sp'], rows[0]['gate_site_abi']['sp'])
                self.assertEqual(x['gate_site_abi']['ra'], 0x84055604 if x['variant']=='cold' else 0x8400e37a)
                self.assertEqual((x['terminal_pc'], x['gate_entry_abi']['ra']), (0x84047000, 0x8400e37e))
        boot = report('COLD_BOOT')
        self.assertFalse(boot['physical'] or boot['post_load_elf'])
        self.assertEqual(set(boot['cases']), {'primary', 'candidate'})
        for role, case in boot['cases'].items():
            hit = case['trace']['pc_hits_all_contexts']
            self.assertEqual((hit['gate_entry'], hit['gate_continuation'], hit['start_store_instruction']), (1, 0, 0))
            inv, = case['trace']['invocations']
            self.assertEqual((inv['hart'], len(inv['helpers']), inv['gate']['outcome']),
                             (0, 7, 'closed-park-observed-no-return'))
            self.assertTrue(inv['gate']['link_observed'] and inv['abi_checks']['gate_entry_link_sp_s0_a0'])
            self.assertEqual(set(case['trace']['rx_word_read_hooks_all_contexts'].values()), {0})
            for s in case['native_reset_proof']['closed_samples']:
                self.assertEqual((s['parked'], s['admission']), ([1]*8, 0))
            if role == 'candidate':
                self.assertEqual((hit['bridge_entry'], hit['c_prefix_entry']), (1, 1))
                self.assertEqual(case['publication']['data_published'], report('COLD_PAIR')['loader']['rows']['candidate']['runtime_data'])

    def test_r7_ring_producer_and_stock_distinction(self):
        h, g, o = report('HOST_WINDOW'), report('GEOMETRY'), report('OWNERSHIP')
        self.assertEqual((len(h['events']), h['hardware_started'], h['observer_mmio_reads'], h['observer_mmio_writes']), (16, False, False, False))
        self.assertEqual(o['host_window'], digest(D/'HOST_WINDOW.json'))
        self.assertEqual(g['retail'], digest(D/'RETAIL_RINGS.json'))
        owners = o['r7']
        for name, value in {'TX0': (0x83040000, 12), 'TX1': (0x83a80000, 301), 'RX0': (0x83038000, 23), 'RX1': (0x8303c000, 23)}.items():
            self.assertEqual((owners[name]['host_dma'], owners[name]['after_wire']), value)
        t = g['trials']
        self.assertEqual(t['observed-r7-host-writes']['words'][-2:], [1024, 512])
        self.assertEqual(t['observed-retail-slices']['words'][-2:], [1024, 1024])
        self.assertEqual([t[k]['native_valid'] for k in ('observed-r7-host-writes', 'observed-retail-slices', 'retail-only-tx1-count-changed')], [1, 0, 1])
        self.assertEqual(t['observed-retail-slices']['geometry'], 'tx-count')
        self.assertFalse(g['active_gate_executed'] or g['physical'] or h['physical'])

    def test_339_exchanges_without_release_or_interrupt(self):
        w, g, s = report('WIRE'), report('GATE_OWNER'), report('STATUS')
        self.assertEqual(s['gate_owner'], digest(D/'GATE_OWNER.json'))
        self.assertEqual(w['wire_sha256'], g['wire'])
        self.assertEqual((g['matched'], s['same_full_wire']), (339, 339))
        self.assertEqual(w['coverage'], {'control-v2': 8, 'native-bootstrap': 6, 'cold-setup': 55, 'rro': 270})
        self.assertEqual(w['control_operations'], {'DISCOVER': 1, 'BIND': 1, 'STOP': 1, 'STATUS': 5})
        self.assertEqual((w['transport']['input_flags'], w['outgoing_flags']), (1, {'7': 339}))
        self.assertFalse(w['safe_reclaim_or_restart_advertised'] or g['observer_guest_writes'] or g['observer_mmio_reads'])
        hit = g['observed_pc_entries']
        self.assertEqual([hit[n] for n in ('wrapper','gate_call','w1700k_cold_ring_gate','npu_barrier_poll')], [1,1,1,9])
        self.assertFalse(any(hit[n] for n in ('gate_return','start_store','bound','sample','same','valid','publish',
                                             'npu_barrier_prepare','npu_barrier_release','npu_barrier_arm','npu_admission_open')))
        self.assertEqual(g['observed_adapter_accesses'], [])
        self.assertEqual([(g['anchors'][n]['after']['worker']['mode'],g['anchors'][n]['after']['worker']['service'])
                          for n in ('337','338','339')], [(0,0),(3,1),(3,1)])
        state = g['terminal']
        self.assertEqual([state['barrier'][k] for k in ('request', 'released', 'armed', 'prepared', 'fault')], [1, 0, 0, 0, 0])
        self.assertEqual((state['barrier']['parked'], state['barrier']['ready'], state['barrier']['drained']), ([1]*8, [0]*8, [0]*5))
        self.assertEqual(state['worker'], {'mode': 3, 'service': 1, 'start': 0, 'feature': 0})
        self.assertEqual((state['admission']['closed'], state['admission']['active']), (1, 0))
        self.assertEqual([(x['hart'], x['action'], x['epoch']) for x in s['isolated_terminal_polls']], [(i, 0, 1) for i in range(8)])
        self.assertFalse(s['hardware'] or report('IRQ')['audit']['device_edge_established'])

    def test_control_xrefs_and_selected_radio_call(self):
        x = report('CONTROL_EDGES')
        self.assertGreater(x['decoded_starts'], 77000)
        for n in ('npu_barrier_record_drain', 'npu_barrier_prepare', 'npu_barrier_release', 'npu_barrier_arm', 'npu_admission_retire_irq'):
            self.assertEqual(x['results'][n]['direct_sites'], [])
        self.assertEqual([s['source'] for s in x['results']['npu_admission_open']['direct_sites']], ['base:npu_emulation_open'])
        r = report('RADIO_POLL')
        self.assertEqual((r['site']['pc'], r['static_input']['loader_call']), ('.text+0x12f48', 0x12d18))
        for chip, target in [('0x7996', 7), ('0x7993', 3)]:
            row = r['cases'][chip]
            self.assertEqual([row[k] for k in ('register', 'mask', 'target', 'timeout_ms', 'tick_ms', 'stop')], [0xe00f0, 7, target, 1000, 10, 0x12f48])
            self.assertEqual(0x12f2c in row['pcs'], chip == '0x7993')
            self.assertEqual(len(row['reads']), 1)

    def test_all_direct_api_workers_and_scoped_regressions(self):
        w, u = report('WORKERS'), report('UNITS')
        self.assertEqual((w['route'], w['model'], w['effort']), ('https://api.openai.com/v1/responses', 'gpt-6.2-sol', 'max'))
        self.assertEqual(set(u), set(w['workers']))
        self.assertEqual(len(u), 12)
        self.assertEqual(w['confirmed_responses'], sum(a['completed'] + a['incomplete'] for r in w['workers'].values() for a in r['runs']))
        for role, r in w['workers'].items():
            self.assertEqual(r['runs'][-1]['status'], 'submitted')
            self.assertTrue(u[role]['passed'])
            self.assertEqual(u[role]['skipped'], 0)
            self.assertEqual(r['integrated'], {p.name: digest(p) for p in (D/'workers'/role).iterdir() if p.is_file()})

    def test_native_reclaim_reads_match_wire_status(self):
        r = report('DRAIN_READS')
        self.assertEqual((r['owner'], r['wire_report']), (digest(D/'GATE_OWNER.json'), digest(D/'WIRE.json')))
        self.assertEqual(r['domains'], ['INGRESS', 'COPY', 'PPE_TUNNEL', 'WIFI_DMA', 'IRQ_PUBLICATION'])
        self.assertEqual([(z['serial'],z['parked']) for z in r['control_snapshots']],
                         [(1,0),(8,0),(9,0),(10,255),(13,255),(23,255),(24,255),(31,255)])
        for z in r['control_snapshots']:
            self.assertEqual((z['epoch'],z['capabilities'],z['ready'],z['drain'],z['released'],z['armed']), (1,0x27,0,0,0,0))
        for phase, case in r['cases'].items():
            parked = phase in ('first-status','terminal')
            obs = case['observed'];rec = obs['npu_barrier_reclaimable']
            self.assertEqual((obs['npu_barrier_workers_parked']['result'],rec['result']), (int(parked),0))
            self.assertEqual([(z['field'],z['value']) for z in rec['reads'] if z['field'].startswith('drained.')],
                             [('drained.INGRESS',0)] if parked else [])
        self.assertFalse(r['shared_barrier_writable'] or r['mutator_called'] or r['hardware'])

    def test_genuine_radio_packers_do_not_supply_ready(self):
        r = report('RADIO_START');self.assertEqual(r['typed_payloads_match'], {'WM': True, 'WA': True, 'DSP': True})
        for name, reference in r['cohorts'].items():
            self.assertEqual({n:v['payload_le'] for n,v in reference['typed'].items()},
                             {'WM':'0100000000649100','WA':'0400000000000000','DSP':'0800000000000000'})
            self.assertEqual(reference['non_symmetric_control']['payload_le'],'0403020178563412')
            for v in reference['typed'].values():
                self.assertEqual((v['cid'], v['wait'], v['payload_bytes'], v['send_executed']), (2,1,8,False))
            cases = reference['poll']['cases'];self.assertEqual([cases[k]['target'] for k in ('0x7996','0x7993')], [7,3])
            self.assertEqual(cases['0x7996']['stop'],0x12f48 if name == 'r7' else 0xffac)
        self.assertFalse(r['physical'] or r['radio_send_executed'] or r['radio_response_injected'] or r['poll_executed'])
