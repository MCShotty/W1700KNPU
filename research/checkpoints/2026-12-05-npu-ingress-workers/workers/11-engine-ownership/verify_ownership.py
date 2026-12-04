#!/usr/bin/env python3
"""Audit ownership_graph.json against the eight named project files, offline.

This is a checker for these specific receipts, not a gate, a simulator, or a
hardware attestation verifier. Free-text interpretations are reviewed notes.
"""
import argparse
import json
from pathlib import Path
import re


CATALOG = {
    's1': ('research/checkpoints/2026-12-05-npu-ingress-workers/INTERFACES.md', 5),
    's2': ('research/checkpoints/2026-12-04-npu-cold-admission/CONTROL_EDGES.json', 221),
    's3': ('research/checkpoints/2026-12-04-npu-cold-admission/DRAIN_READS.json', 526),
    's4': ('research/checkpoints/2026-12-04-npu-cold-admission/OWNERSHIP.json', 46),
    's5': ('research/checkpoints/2026-11-18-npu-pci-stop-status/EVIDENCE.json', 59),
    's6': ('research/checkpoints/2026-11-18-npu-ppe-stop/EVIDENCE.json', 104),
    's7': ('research/checkpoints/2026-12-04-tx7-joint-irq/JOINT.json', 1828),
    's8': ('firmware/npu/barrier.h', 53),
}
OBS_SOURCES = {
    'offline_scope': 's1', 'control_edges': 's2', 'cold_status': 's3',
    'cold_reads': 's3', 'r7_geometry': 's4', 'pci_stock': 's5',
    'pci_nov_module': 's5', 'ppe_deinit': 's6', 'ppe_qdma_host': 's6',
    'joint_identity': 's7', 'joint_cpu_cut': 's7', 'joint_pending_tx': 's7',
    'joint_hold': 's7', 'joint_irq': 's7', 'joint_rro': 's7', 'joint_status': 's7',
    'barrier_contract': 's8',
}
# Independently bind each graph edge's actor, target, software epochs and
# evidence. Including a contrast receipt in evidence does not transfer ownership.
EDGES = {
    'cpu_admission': ('host_cpu', 'adapter_rings', 'cold_request joint_control',
                      'offline_scope control_edges cold_status joint_cpu_cut joint_rro'),
    'mac_ingress': ('external_mac', 'ingress_boundary', '',
                    'offline_scope pci_stock joint_identity joint_rro'),
    'wfdma_retire': ('external_wfdma', 'wifi_mappings', '',
                     'pci_stock pci_nov_module joint_identity joint_hold joint_pending_tx'),
    'adapter_retire': ('en7581_adapter', 'adapter_rings', '',
                       'r7_geometry joint_cpu_cut joint_pending_tx joint_identity'),
    'ppe_tunnel_retire': ('ppe', 'tunnel_work', '', 'ppe_deinit ppe_qdma_host'),
    'qdma_retire': ('qdma', 'qdma_mappings', '', 'ppe_qdma_host'),
    'worker_park': ('rv32', 'barrier_slots', 'cold_request joint_control',
                    'barrier_contract control_edges cold_reads cold_status joint_status'),
    'host_irq_join': ('host_irq', 'adapter_rings', 'joint_control', 'joint_irq joint_rro joint_status'),
    'irq_publication': ('irq_publisher_unknown', 'host_irq', '', 'joint_identity joint_irq control_edges'),
    'copy_retire': ('copy_owner_unknown', 'copy_mappings', '', 'barrier_contract cold_reads'),
}
DOMAINS = {
    'INGRESS': ('zero_at_first_status_and_terminal', ['cpu_admission', 'mac_ingress', 'adapter_retire']),
    'COPY': ('not_reached', ['copy_retire']),
    'PPE_TUNNEL': ('not_reached', ['ppe_tunnel_retire', 'qdma_retire']),
    'WIFI_DMA': ('not_reached', ['wfdma_retire']),
    'IRQ_PUBLICATION': ('not_reached', ['irq_publication', 'host_irq_join']),
}


class VerificationError(ValueError):
    pass


def require(ok, label):
    if not ok:
        raise VerificationError(label)


def same(actual, expected, label):
    # JSON comparison avoids Python's True == 1 and False == 0.
    encode = lambda obj: json.dumps(obj, sort_keys=True, allow_nan=False)
    if encode(actual) != encode(expected):
        raise VerificationError(f'{label}: expected {expected!r}, got {actual!r}')


def fields(obj, expected, label):
    require(isinstance(obj, dict), f'{label}: expected object')
    for key, val in expected.items():
        require(key in obj, f'{label}.{key}: missing')
        same(obj[key], val, f'{label}.{key}')


def load_json(text):
    def pairs(items):
        data = {}
        for key, val in items:
            require(key not in data, f'duplicate JSON key {key}')
            data[key] = val
        return data

    def constant(val):
        raise VerificationError(f'invalid JSON constant {val}')

    return json.loads(text, object_pairs_hook=pairs, parse_constant=constant)


def load_graph():
    return load_json(Path(__file__).with_name('ownership_graph.json').read_text(encoding='utf-8'))


def read_receipts(root):
    root = Path(root).resolve(strict=True)
    docs = {}
    for sid, (rel, count) in CATALOG.items():
        p = (root / rel).resolve(strict=True)
        require(root in p.parents and p.is_file(), f'{sid}: not a project-local regular file')
        text = p.read_text(encoding='utf-8')
        lines = text.splitlines()
        same(len(lines), count, f'{sid}.line_count')
        docs[sid] = load_json(text) if p.suffix == '.json' else lines
    return docs


def audit_graph(g):
    same(g['schema'], 'w1700k.offline.engine-ownership/1', 'graph.schema')
    same(g['sources'], {k: v[0] for k, v in CATALOG.items()}, 'graph.sources')
    fields(g['decision'], {'platform_retirement_proven': False, 'reclaimable_proven': False,
                          'pending_tx_owner': 'retain'}, 'graph.decision')
    same({name: obs['source'] for name, obs in g['observations'].items()}, OBS_SOURCES,
         'graph.observations.sources')
    for name, obs in g['observations'].items():
        require(bool(obs['lines']), f'graph.observations.{name}: missing span')
        for lo, hi in obs['lines']:
            require(type(lo) is int and type(hi) is int and 1 <= lo <= hi <= CATALOG[obs['source']][1],
                    f'graph.observations.{name}: bad span')
    same(sorted(g['edges']), sorted(EDGES), 'graph.edge_ids')
    for name, (owner, to, epochs, evidence) in EDGES.items():
        edge = g['edges'][name]
        label = f'graph.edges.{name}'
        require(owner in g['nodes'] and to in g['nodes'], f'{label}: missing node')
        critical = {'owner': owner, 'from': owner, 'to': to, 'evidence': evidence.split(),
                    'software_generations': epochs.split(), 'platform_generation_observable': False,
                    'platform_retirement': 'unproven'}
        fields(edge, critical, label)
        notes = {'observed_operation', 'missing_positive', 'next_measurement'}
        require(set(edge) == set(critical) | notes, f'{label}: unrecognized fields')
        for note in notes:
            require(isinstance(edge[note], str) and edge[note].strip(), f'{label}.{note}: missing note')
    same(g['barrier_domains'], {d: {'predicate_read': r, 'related_obligations': e}
                                for d, (r, e) in DOMAINS.items()}, 'graph.barrier_domains')
    for name in ('cold_request', 'joint_control'):
        fields(g['generations'][name], {'observable': True, 'sample': 1}, f'graph.generations.{name}')
    require(set(g['generations']) == {'cold_request', 'joint_control', 'rule'}, 'graph.generation spaces')


def audit_text(s1, s8):
    require('distinction between host CPU admission and external ingress retirement' in s1[4],
            's1: admission/retirement distinction')
    require('The hardware does not run here' in s1[2], 's1: offline scope')
    same(s8[5:7], ['#define NPU_BARRIER_WORKERS 8u', '#define NPU_BARRIER_DOMAINS 5u'], 's8.counts')
    same(re.findall(r'NPU_DRAIN_([A-Z_]+)', '\n'.join(s8[8:15])), list(DOMAINS), 's8.domains')
    contract = '\n'.join(s8[23:27])
    for phrase in ('serialized coordinator writes control/domain fields; each hart owns its slots',
                   'Any owner may atomically latch fault; only contained cold init clears it',
                   'Cold initialization requires independent containment of every previous user'):
        require(phrase in contract, f's8.contract: {phrase}')
    same(s8[33:36], ['    uint32_t parked[NPU_BARRIER_WORKERS];',
                     '    uint32_t ready[NPU_BARRIER_WORKERS];',
                     '    uint32_t drained[NPU_BARRIER_DOMAINS];'], 's8.slots')


def audit_selection(g, s2, j):
    sel = g['identity']['selected']
    fields(s2, {'selected_code': sel['code'], 'selected_manifest': sel['pair'],
                'decoded_starts': 77107, 'manifest_hooks': 173, 'overlay_exec_sections': 25}, 's2')
    require('No proof excluding computed indirect calls, arbitrary memory writes, or a hardware actor.'
            in s2['limits'], 's2.limits')
    for name in ('npu_admission_retire_irq', 'npu_barrier_record_drain', 'npu_barrier_prepare',
                 'npu_barrier_release', 'npu_barrier_arm'):
        same(s2['results'][name]['direct_sites'], [], f's2.{name}.direct_sites')
    for name, pairs in (
        ('npu_barrier_stop', [(2214855836, 'base:npu_admission_close'),
                              (2214857110, 'base:npu_admission_control')]),
        ('npu_admission_control', [(2214870934, 'base:npu_control_v2_dispatch_gate'),
                                    (2214870976, 'base:npu_control_v2_dispatch_gate')]),
    ):
        same(s2['results'][name]['direct_sites'],
             [dict(kind='adjacent-auipc/jalr', site=site, source=src) for site, src in pairs],
             f's2.{name}.direct_sites')
    for name, wanted in (
        ('npu_admission_idle', {(2214873460, 'base:npu_emulation_idle'),
                                (2214883616, 'cold-rings:w1700k_cold_ring_gate')}),
        ('npu_barrier_poll', {(2214856186, 'base:npu_admission_idle'),
                               (2214883456, 'cold-rings:w1700k_cold_ring_gate')}),
    ):
        sites = {(x['site'], x['source']) for x in s2['results'][name]['direct_sites']}
        require(wanted <= sites, f's2.{name}: selected idle/cold-ring edge missing')

    boot = j['boot']
    hist = g['identity']['history']
    fields(boot['selected'], sel, 's7.boot.selected')
    fields(boot['selected'], {'code': s2['selected_code'], 'pair': s2['selected_manifest'],
                              'predecessor': hist['joint_predecessor'], 'raw_reset': True,
                              'prefix_injected': False, 'post_load_elf_injected': False}, 's7.boot.selected')
    same(j['bundle']['raw'], dict(code=sel['code'], data=sel['data'], manifest=sel['pair']), 's7.bundle.raw')
    fields(boot, {'prefix_messages': 301, 'equal_queue_returns': 4,
                  'normalized_fields': ['lock', 'manifest'], 'constructor': j['constructor']}, 's7.boot')
    require(boot['constructor'] != boot['predecessor_constructor'], 's7.constructor: distinct predecessor')
    require(boot['selected']['predecessor'] not in (sel['code'], sel['pair']), 's7.predecessor collapsed')
    fields(j, {'source_lock': sel['lock'], 'radio': sel['radio'], 'label': 'joint7-b',
               'wire': hist['tx6p2_wire'], 'compared_tx6p2': hist['tx6p2_wire'],
               'physical': False, 'guest_hardware_timing': False, 'current_radio_ready': False,
               'device_irq': False, 'drain': False, 'packet_retired': False}, 's7')


def audit_cold(g, s):
    fields(s, g['identity']['cold_predicate'], 's3.identity')
    fields(s, {'hardware': False, 'shared_barrier_writable': False, 'mutator_called': False,
               'domains': list(DOMAINS)}, 's3')
    require('not evidence about physical occupancy' in s['scope'], 's3.scope')
    head = [['fault', 0], ['request', 1], ['released', 0]]
    all_parked = head + [[f'parked.{i}', 1] for i in range(8)] + head
    cases = {
        'first-discovery': (1, head + [['parked.0', 0]], 0, head + [['parked.0', 0]]),
        'first-status': (1, all_parked, 1, all_parked + [['drained.INGRESS', 0]]),
        'terminal': (1, all_parked, 1, all_parked + [['drained.INGRESS', 0]]),
        'terminal-stale-argument': (2, head[:2], 0, head[:2]),
    }
    same(sorted(s['cases']), sorted(cases), 's3.case_ids')
    for name, (e, slots, parked_result, reclaim) in cases.items():
        here = 's3.cases.' + name
        case = s['cases'][name]
        same(case['epoch_argument'], e, here + '.epoch_argument')
        for fn, addr, result, reads in (
            ('npu_barrier_workers_parked', 2214854928, parked_result, slots),
            ('npu_barrier_reclaimable', 2214855244, 0, reclaim),
        ):
            hit = case['observed'][fn]
            fields(hit, dict(addr=addr, result=result), f'{here}.{fn}')
            same([[x['field'], x['value']] for x in hit['reads']], reads, f'{here}.{fn}.reads')
            if reads[-1][0] == 'drained.INGRESS':
                same(hit['reads'][-1]['pc'], 2214855382, f'{here}.{fn}.first_drain_pc')
    wanted = [('DISCOVER', 1, 0), ('BIND', 8, 0), ('STOP', 9, 0)]
    wanted += [('STATUS', serial, 255) for serial in (10, 13, 23, 24, 31)]
    same(s['control_snapshots'], [dict(operation=op, serial=serial, parked=p, epoch=1,
                                      capabilities=39, drain=0, ready=0, released=0, armed=0)
                                  for op, serial, p in wanted], 's3.control_snapshots')


def audit_adapter(g, s, j):
    fields(s, g['identity']['adapter_map'], 's4.identity')
    fields(s, {'hardware': False, 'r7_valid_geometry': True, 'retail_tx1_count': 1024,
               'comparison': 'Register writes belong to the 301-wire host run; geometry was executed separately on the recorded words.'}, 's4')
    layout = {
        'RX0': (23, 12288, 1073757672, 2198044672, 3199360, 515953024),
        'RX1': (23, 12288, 1073757800, 2198061056, 3199376, 515953040),
        'TX0': (12, 212992, 1610637312, 2198077440, 3199136, 515952800),
        'TX1': (301, 106496, 1611841536, 2208825344, 3199152, 515952816),
    }
    keys = ('after_wire', 'bytes', 'cpu_queue', 'host_dma', 'regmap_offset', 'rv_register')
    same(s['r7'], {name: dict(zip(keys, row), arm_return=285215860)
                  for name, row in layout.items()}, 's4.r7')
    # Value correlation across receipts only; no common runtime epoch inferred.
    same(j['boot']['selected']['registrations'],
         [[70+i, 285276432, s['r7'][f'RX{i}']['cpu_queue']] for i in range(2)], 's7 RX queue correlation')
    same(j['packet']['provider_index_register'], s['r7']['TX1']['regmap_offset'], 's7 TX1 map correlation')


def audit_history(g, pci, ppe):
    h = g['identity']['history']
    fields(pci, {'scope': 'pinned host instructions and static PCI registration; no live bus or DMA observation'}, 's5')
    fields(pci['current'], {'module_sha256': h['nov_pci_module'], 'enable_idle_poll_call': '.text+0x479c',
                            'cleanup_disable_then_release_calls': ['.text+0x5e14', '.text+0x5e1c'],
                            'reset_sleep_then_tx_cleanup_calls': ['.text+0x5b70', '.text+0x5b94']}, 's5.current')
    fields(pci['stock'], {
        'bus_started_bit_cleared_before_dispatch': True, 'bus_stop_callback_status_checked': False,
        'pci_traffic_stop': {'has_relocation': False, 'return': -95, 'slot': '.data+0x138'},
        'pdma_stop': {'entry': '.text+0xcc4', 'pci_bar_idle_register': '0xd7044', 'busy_mask': 1,
                      'maximum_busy_samples': 101, 'idle_return': 0, 'missing_accessor_can_return': 0,
                      'timeout_return': 1, 'timeout_still_runs_interrupt_shutdown': True},
    }, 's5.stock')
    fw = ppe['firmware']
    fields(fw, {'deinit_handler': '0x84005eae', 'initial_deinit_slot': '0x3e900134',
                'operation': [5, 1, 2], 'reply_constant': 1, 'executed_on_board': False}, 's6.firmware')
    for pc, callees in [('0x84005eae', ['0x84008c94']), ('0x84008c94', ['0x840075d6', '0x84007c08'])]:
        same(fw['checked_cfg'][pc]['calls'], callees, f's6.firmware.checked_cfg.{pc}.calls')
    q9 = '.local/npu-build-scratch/native-c2/native-memory-hook-pair-q9/pair/CODE.bin'
    same(fw['inputs'][q9], h['nov_ppe_q9_code'], 's6 firmware Q9 pin (metadata only)')
    require(fw['inputs'][q9] != g['identity']['selected']['code'], 's6 Q9 is not selected CODE')
    fields(ppe['host'], {'ppe_result_discarded': True, 'qdma_busy_mask': '0xa',
                         'qdma_timeout_reaches_tx_cleanup': True,
                         'same_as_newly_linked_candidate_proven': False}, 's6.host')
    fields(ppe, {'physical_ppe_tunnel_drain_proven': False,
                 'physical_qdma_retirement_proven': False}, 's6')


JOINS = [['call', 70, 318774336], ['return', 70], ['call', 71, 318774336], ['return', 71],
         ['call', None, 318774368], ['return', None]]
HOLD_WRITES = [[868872, 337641472], [885256, 337641472]]


def audit_joint(j):
    a = j['first_doorbell']['active']
    b = j['first_doorbell']['stopped']
    calls = ['mt76_dma_tx_queue_skb', 'mt76_dma_kick_queue', 'mt76_npu_tx_kick']
    for name, x in [('active', a), ('stopped', b)]:
        fields(x, dict(wire=339, cut=532, calls=calls, before_producer=0, consumer=0,
                       queue_returns=[0], retired=False, physical=False), f's7.first_doorbell.{name}')
    fields(a, {'stopped': False, 'stop': None, 'admission': None, 'producer': 1,
               'provider_writes': [[3199160, 1]], 'bar_writes': []}, 's7.first_doorbell.active')
    fields(b, {'stopped': True, 'stop': -95, 'admission': -108, 'producer': 0,
               'provider_writes': [], 'joins': JOINS}, 's7.first_doorbell.stopped')
    same(b['owner'], a['owner'], 's7.first_doorbell.pending_owner_retained')
    fields(a['owner'], {'queued': 1, 'head': 1, 'tail': 0, 'token': 8192}, 's7.first_doorbell.owner')
    pkt = j['packet']
    fields(pkt, {'bytes': 96, 'producer': 1, 'consumer': 0, 'token': 8192, 'linux_token_count': 1,
                 'physical_tx': False, 'physical_drains': 0, 'completed': False, 'txfree': False,
                 'descriptor_sha256': a['owner']['descriptor'], 'packet_sha256': a['owner']['payload']}, 's7.packet')
    fields(j['rro'], {'host_pollers': [19, 20], 'queued': [0]*6, 'bar_writes': [], 'wire': 339}, 's7.rro')
    outcomes = {
        'busy': (-110, 101, 101, False, 0), 'forced': (-95, 1, 0, False, 0),
        'first': (-95, 1, 0, False, 0), 'irq': (-95, 1, 0, False, 65536),
        'held0': (-95, 1, 0, False, 0), 'held1': (-95, 1, 0, False, 0),
        'l1': (-22, 1, 0, True, 0),
    }
    same(sorted(j['modes']), sorted(outcomes), 's7.mode_ids')
    for mode, (rc, reads, waits, local_join, late) in outcomes.items():
        case = j['modes'][mode]
        label = f's7.modes.{mode}'
        fields(case['hold'], dict(rc=rc, busy_reads=reads, waits=waits, local_rro_joined=local_join,
                                  late_status=late, admission=-108, writes=HOLD_WRITES,
                                  before=[337641477]*2, after=[337641472]*2,
                                  irq_before=[65536, 131072], irq_after=[0, 0],
                                  producer=1, consumer=0, token=8192, retained=True,
                                  physical=False, txfree=False, journal_unchanged=True,
                                  descriptor=pkt['descriptor_sha256'], payload=pkt['packet_sha256'],
                                  parked=255, drained=0, ready=0, released=0, armed=0), label + '.hold')
        fields(case['second_status'], dict(wire=341, sequence=335, generation=1, capabilities=39,
                                           parked=255, drained=0, ready=0, released=0, armed=0),
               label + '.second_status')
        fields(case['joint'], {'joins': JOINS, 'retained': True, 'physical': False}, label + '.joint')
        fields(case['joint']['late'], {'first_doorbell': False, 'provider': [], 'bar': [],
                                       'queue_unlocked': True}, label + '.joint.late')
    l1 = j['modes']['l1']['hold']
    same(l1['actions'][:3], ['mt7996_npu_hw_stop', 'mt7996_npu_rro_reset_close',
                            'mt7996_npu_rro_reset_join'], 's7.l1 close/join')
    require({'ieee80211_stop_queues', 'disable_delayed_work_sync', 'cancel_work_sync',
             'napi_disable', 'synchronize_rcu'} <= set(l1['host_services']), 's7.l1 host services')

    for name, irq, cut in [('held0', 70, 80), ('held1', 71, 412)]:
        joint = j['modes'][name]['joint']
        fields(joint['frames'], dict(cut=cut, disjoint=True), f's7.{name}.frames')
        window = joint['window']
        sequence = [['irq-cut', irq, cut], ['wait', irq], ['irq-return', irq], ['joined', irq], ['grace']]
        require(all(x in window for x in sequence), f's7.{name}.window events')
        positions = [window.index(x) for x in sequence]
        same(positions, sorted(positions), f's7.{name}.window ordering')
    same(j['modes']['held1']['joint']['late']['poll'],
         ['mt76_npu_io_admit', 'modeled-completion', 'mt7996_rx_poll_complete', 'mt76_npu_rearm_irq'],
         's7.held1 modeled late poll')
    events = j['modes']['irq']['hold']['irq_events']
    same([e for e in events if e[0] in ('w1c', 'injected-reassertion')],
         [['w1c', 3199024, 65536, 196608, 131072], ['w1c', 3199024, 131072, 131072, 0],
          ['injected-reassertion', 3199024, 65536]], 's7.irq W1C then reassertion')


def verify(graph, receipts):
    try:
        audit_graph(graph)
        s1, s2, s3, s4, s5, s6, s7, s8 = (receipts[f's{i}'] for i in range(1, 9))
        audit_text(s1, s8)
        audit_selection(graph, s2, s7)
        audit_cold(graph, s3)
        audit_adapter(graph, s4, s7)
        audit_history(graph, s5, s6)
        audit_joint(s7)
    except (KeyError, TypeError, IndexError, AttributeError) as exc:
        raise VerificationError(f'malformed graph or receipt: {exc}') from exc
    return {
        'verification': 'named_receipt_consistency_only',
        'sources': list(CATALOG),
        'edge_platform_retirement': {k: e['platform_retirement'] for k, e in graph['edges'].items()},
        'worker_probe': {'epoch': 1, 'parked_predicate': 1, 'reclaimable_predicate': 0,
                         'first_drain_read': 'INGRESS', 'first_drain_value': 0},
        'platform_retirement_proven': False,
        'reclaimable_proven': False,
        'pending_tx_owner': 'retain',
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('project_root', type=Path, help='root containing the eight named files')
    args = parser.parse_args()
    try:
        report = verify(load_graph(), read_receipts(args.project_root))
    except (OSError, ValueError) as exc:
        parser.exit(1, f'ownership receipt verification failed: {exc}\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
