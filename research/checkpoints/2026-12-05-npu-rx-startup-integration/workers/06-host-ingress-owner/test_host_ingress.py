"""Offline unit tests on synthetic projections of the public receipt schemas.

The fixtures are dictionaries, not traces executed on any host/guest or device.
Long selection/hash labels are shared where they are not the subject of a test.
"""
from copy import deepcopy
import unittest

import host_ingress as audit


def fixture():
    rings = {
        'hardware': False, 'r7_valid_geometry': True, 'retail_tx1_count': 1024,
        'host_window': '7febe75d89030fe5f0aeb9755830058e478a58609becec07c12a156fb500a15e',
        'geometry': '92ab8103bf02cb07788a5c52a38edf078cf371b5cef085cfa5d358af21f8c993',
        'r7': {},
    }
    for n, seq, size, q, dma, offset, rv in (
        ('TX0', 12, 212992, 1610637312, 2198077440, 3199136, 515952800),
        ('TX1', 301, 106496, 1611841536, 2208825344, 3199152, 515952816),
        ('RX0', 23, 12288, 1073757672, 2198044672, 3199360, 515953024),
        ('RX1', 23, 12288, 1073757800, 2198061056, 3199376, 515953040),
    ):
        rings['r7'][n] = dict(after_wire=seq, bytes=size, cpu_queue=q, host_dma=dma,
                              regmap_offset=offset, rv_register=rv, arm_return=285215860)
    qskb = 'mt76_dma_tx_queue_skb'
    admit = 'mt76_npu_io_admit'
    kicks = ['mt76_dma_kick_queue', 'mt76_npu_tx_kick']
    owner = dict(token=8192, skb=1611902976, dma=2262827008, txwi=1390673996, head=1, tail=0,
                 queued=1, descriptor=audit.OWNER['descriptor'], payload=audit.OWNER['payload'])
    joins = [['call', 70, 318774336], ['return', 70], ['call', 71, 318774336], ['return', 71],
             ['call', None, 318774368], ['return', None]]
    bindings = [[70, 285276432, 1073757672], [71, 285276432, 1073757800]]
    common = dict(body=audit.BODY, tail=audit.TAIL, cut=532, wire=339, before_producer=0,
                  consumer=0, calls=[qskb, *kicks], frames=1, queue_returns=[0], dequeues=2,
                  rate_requests=1, owner=owner, retired=False, physical=False,
                  stack='ca64b09d78d9537d8a9077c3d23a14166f2758922afa8ced1ceee9cef3da82f2')
    burst = {
        'active': deepcopy(dict(common, stopped=False, stop=None, admission=None, producer=1,
                                provider_writes=[[3199160, 1]], bar_writes=[], joins=[])),
        'stopped': deepcopy(dict(common, stopped=True, stop=-95, admission=-108, producer=0,
                                 provider_writes=[], joins=joins,
                                 bar_writes=[['stop', 537739784, 4, 337641472],
                                             ['stop', 537756168, 4, 337641472]])),
    }
    functions = {name: dict(entry=entry) for name, entry in [(qskb, 285225416), (kicks[0], 285215584),
                 (kicks[1], 285280200), ('mt76_npu_disable_irqs', 285275492),
                 ('mt76_npu_irq_handler', 285276432), ('mt76_npu_rx_poll', 285278408)]}
    functions['mt76_txq_send_burst'] = dict(entry=285258828, bytes=712, sha256=audit.BODY)
    packet = dict(actions=[qskb, admit, 'mt7996_tx_prepare_skb', 'mt76_token_consume',
                           'mt76_npu_dma_add_buf', kicks[0]], bytes=96, streaming_maps=2,
                  token=8192, linux_token_count=1, descriptor_sha256=owner['descriptor'],
                  packet_sha256=owner['payload'], provider_index_register=3199152,
                  producer=1, consumer=0, completed=False, txfree=False,
                  physical_tx=False, physical_drains=0, coordinator_still_parked=True,
                  radio_commands=0)
    states = dict(armed=0, drained=0, parked=255, ready=0, released=0)
    modes = {}
    for mode, rc, polls, s0, s1 in (
        ('busy', -110, 101, 0, 0), ('first', -95, 1, 0, 0), ('forced', -95, 1, 0, 0),
        ('held0', -95, 1, 65536, 0), ('held1', -95, 1, 0, 0),
        ('irq', -95, 1, 196608, 131072), ('l1', -22, 1, 0, 0),
    ):
        regs = [['cpu-mask', 70], ['cpu-mask', 71], ['mask', 3199028, 65536, 0],
                ['read', 3199028, 0], ['read', 3199024, s0],
                ['mask', 3199032, 0 if mode == 'held1' else 131072, 0],
                ['read', 3199032, 0], ['read', 3199024, s1]]
        if mode == 'irq':
            regs.insert(5, ['w1c', 3199024, 65536, 196608, 131072])
            regs.extend([['w1c', 3199024, 131072, 131072, 0], ['injected-reassertion', 3199024, 65536]])
        actions = ['mt7996_dma_hold_npu', 'mt76_npu_disable_irqs', '__mt76_poll', admit]
        if mode == 'l1':
            actions[:0] = ['mt7996_npu_hw_stop', 'mt7996_npu_rro_reset_close', 'mt7996_npu_rro_reset_join']
        hold = dict(states, actions=actions, admission=-108, rc=rc, before=[337641477, 337641477],
                    after=[337641472, 337641472], writes=[[868872, 337641472], [885256, 337641472]],
                    busy_reads=polls, waits=101 if mode == 'busy' else 0, irq_events=regs,
                    irq_before=[65536, 131072], irq_after=[0, 0], late_status=65536 if mode == 'irq' else 0,
                    mode='forced' if mode in ('first','held0','held1') else mode, local_rro_joined=(mode == 'l1'),
                    token=8192, producer=1, consumer=0, retained=True, physical=False,
                    txfree=False, journal_unchanged=True, descriptor=owner['descriptor'], payload=owner['payload'],
                    second_status=341, second_status_sequence=335)
        window = frames = None
        poll = []
        if mode == 'held0':
            frames = dict(cut=80, disjoint=True)
            window = [['irq-cut', 70, 80], ['stop-ack', 65536], ['wait', 70], ['irq-return', 70],
                      ['joined', 70], ['joined', 71], ['grace']]
        if mode == 'held1':
            frames = dict(cut=412, disjoint=True)
            window = [['irq-read', 3199024, 131072], ['irq-mask', 131072], ['irq-read', 3199032, 0],
                      ['irq-ack', 131072], ['native-napi-prep', 1073754144], ['enqueue-napi', 1073754144],
                      ['irq-cut', 71, 412], ['joined', 70], ['wait', 71], ['irq-return', 71],
                      ['joined', 71], ['grace']]
            poll = [admit, 'modeled-completion', 'mt7996_rx_poll_complete', 'mt76_npu_rearm_irq']
        work = dict(mode=mode, physical=False, retained=True, registered=deepcopy(bindings), frames=frames,
                    joins=deepcopy(joins), window=window, status=341,
                    late=dict(bar=[], provider=[], native=kicks[:], queue_unlocked=True,
                              tail=audit.TAIL, first_doorbell=False, poll=poll))
        modes[mode] = dict(first_status=340, hold=hold, joint=work,
                           second_status=dict(states, wire=341, sequence=335, generation=1, capabilities=39))
    j = dict(label='joint7-b', requests=339, hardware_messages=38, full_module=True, irq_requested=3,
             irqs=[70, 71], physical=False, drain=False, device_irq=False, current_radio_ready=False,
             guest_hardware_timing=False, packet_retired=False, original_radio_pci_at_mcu=True,
             rro_repeat=True, radio=audit.RADIO, packet=packet, first_doorbell=burst, modes=modes,
             boot=dict(prefix_messages=301, setup_messages=38, equal_queue_returns=4,
                       selected=dict(core=audit.CORE, radio=audit.RADIO, raw_reset=True, prefix_injected=False,
                                     post_load_elf_injected=False, registrations=bindings,
                                     core_functions=functions)))
    return j, rings, control()


def control():
    out = dict(hardware=False, mutator_called=False, shared_barrier_writable=False,
               domains=['INGRESS', 'COPY', 'PPE_TUNNEL', 'WIFI_DMA', 'IRQ_PUBLICATION'],
               linked_base='e1803e859c0975076aca6a790b013dae0c6ed9a7ff959aa14c408a262bb890ac',
               owner='ce7fe3dc3996ffb359b8cd4628f77d58efb755238f225b347f05c879d8fb3740',
               control_snapshots=[], cases={})
    words = ['fault', 'request', 'released'] + [f'parked.{i}' for i in range(8)]
    words += ['fault', 'request', 'released', 'drained.INGRESS']
    offsets = [2, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 118, 128, 138]
    for seq, op in zip([1, 8, 9, 10, 13, 23, 24, 31], ['DISCOVER', 'BIND', 'STOP'] + ['STATUS'] * 5):
        out['control_snapshots'].append(dict(serial=seq, operation=op, epoch=1, capabilities=39,
                                             ready=0, drain=0, released=0, armed=0,
                                             parked=0 if seq < 10 else 255))
    for case, arg, vals in [
        ('first-discovery', 1, [0, 1, 0, 0]), ('first-status', 1, [0, 1, 0] + [1]*8 + [0, 1, 0, 0]),
        ('terminal', 1, [0, 1, 0] + [1]*8 + [0, 1, 0, 0]), ('terminal-stale-argument', 2, [0, 1]),
    ]:
        functions = {}
        for suffix, entry in (('workers_parked', 2214854928), ('reclaimable', 2214855244)):
            loads = vals[:-1] if len(vals) == 15 and suffix == 'workers_parked' else vals
            functions['npu_barrier_' + suffix] = dict(addr=entry,
                reads=[dict(field=f, pc=entry + delta, value=v) for f, delta, v in zip(words, offsets, loads)],
                result=int(len(loads) == 14))
        out['cases'][case] = dict(epoch_argument=arg, observed=functions)
    return out


class TraceTests(unittest.TestCase):
    def reject(self, doc, path, replacement):
        data = fixture()
        node = data[doc]
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = replacement
        with self.assertRaises(audit.EvidenceError):
            audit.audit(*data)

    def test_full_burst_retention_is_not_new_stage_acceptance(self):
        samples = fixture()
        original = deepcopy(samples)
        r = audit.audit(*samples)
        self.assertEqual(samples, original)
        s = r['observed_projections']['s4']
        a, b = (s['first_doorbell'][x] for x in ('active', 'stopped'))
        self.assertEqual(a['owner'], b['owner'])
        self.assertEqual(a['stack'], b['stack'])
        self.assertEqual((a['before_producer'], b['before_producer']), (0, 0))
        self.assertEqual(([a['producer'], a['consumer']], [b['producer'], b['consumer']]), ([1, 0], [0, 0]))
        self.assertEqual((a['provider_writes'], b['provider_writes']), ([[0x30d0b8, 1]], []))
        self.assertEqual((b['queue_returns'], b['frames'], b['admission']), ([0], 1, -108))
        self.assertTrue(r['attribution']['tx_ownership']['retained_pending'])
        self.assertFalse(r['attribution']['tx_ownership']['completion_observed'])
        self.assertEqual(s['modes']['first']['hold']['producer'], 1)  # separate already-posted cohort
        self.assertFalse(r['attribution']['host_ingress']['new_tx_enqueue_after_stop_observed'])

    def test_real_call_sites_have_distinct_read_namespaces(self):
        r = audit.audit(*fixture())
        reads = r['read_sources']
        self.assertEqual(reads['stop_irq']['cpu'], 'mt76_npu_disable_irqs')
        self.assertEqual(reads['stop_irq']['reads_by_mode']['irq'],
                         [[0x30d034, 0], [0x30d030, 0x30000], [0x30d038, 0], [0x30d030, 0x20000]])
        self.assertEqual(reads['isr_irq']['reads'], [[0x30d030, 0x20000], [0x30d038, 0]])
        self.assertEqual(reads['wfdma']['gate_cfg_offsets'], [0xd4208, 0xd8208])
        self.assertEqual(reads['tx1_indices']['provider_offsets'], [0x30d0b8, 0x30d0bc])
        self.assertIn('not a native regmap_read', reads['tx1_indices']['reader'])
        modes = r['observed_projections']['s4']['modes']
        self.assertEqual((modes['busy']['hold']['rc'], modes['busy']['hold']['busy_reads']), (-110, 101))
        self.assertEqual(modes['irq']['hold']['late_status'], 0x10000)
        self.assertTrue(modes['l1']['hold']['local_rro_joined'])
        self.assertEqual(r['attribution']['host_ingress']['held1_poll_s3'],
                         dict(poll_result=0, admit=-108, rearm=-108))

    def test_terminal_and_wrong_generation_do_not_credit_a_witness(self):
        j, g, d = fixture()
        j['extra_unqualified_claim'] = 'physical acknowledge'  # not a used field
        r = audit.audit(j, g, d)
        out = r['attribution']['terminal']
        self.assertFalse(r['witness_credit'])
        self.assertEqual(out['physical_upstream_ack'], 'not observed; hardware capability unknown')
        self.assertEqual((out['workers_parked'], out['reclaimable']), (1, 0))
        self.assertEqual(out['domain_loads'], dict(INGRESS=0, COPY=None, PPE_TUNNEL=None,
                                                 WIFI_DMA=None, IRQ_PUBLICATION=None))
        obs = r['observed_projections']['s7']['cases']
        for case in ('first-discovery', 'first-status', 'terminal', 'terminal-stale-argument'):
            self.assertEqual(obs[case]['observed']['npu_barrier_reclaimable']['result'], 0)
        for p in obs['terminal-stale-argument']['observed'].values():
            self.assertEqual(p['result'], 0)
            self.assertEqual([load['field'] for load in p['reads']], ['fault', 'request'])

    def test_ownership_and_admission_cannot_substitute_for_each_other(self):
        for path, val in (
            (('stopped', 'queue_returns'), [-108]),
            (('stopped', 'admission'), 0),
            (('stopped', 'owner', 'token'), 8193),
            (('stopped', 'provider_writes'), [[3199160, 1]]),
            (('stopped', 'retired'), True),
            (('active', 'provider_writes'), []),
            (('stopped', 'bar_writes', 0, 0), 'resume'),
        ):
            with self.subTest(path=path):
                self.reject(0, ('first_doorbell', *path), val)

    def test_irq_ack_mask_and_pending_bit_do_not_replace_joins(self):
        for path, val in (
            (('held0', 'joint', 'window', 3), ['joined', 70]),
            (('held1', 'joint', 'window', 8), ['wait', 70]),
            (('held1', 'joint', 'joins', 4), ['call', 71, 318774336]),
            (('held1', 'joint', 'late', 'provider'), [[3199032, 131072]]),
            (('irq', 'hold', 'late_status'), 0),
            (('busy', 'hold', 'busy_reads'), 1),
            (('l1', 'hold', 'local_rro_joined'), False),
            (('forced', 'hold', 'irq_events', 3, 1), 0xd4208),
        ):
            with self.subTest(path=path):
                self.reject(0, ('modes', *path), val)
        self.reject(0, ('irqs',), [118, 119])  # wrong number space, same pair width
        self.reject(1, ('r7', 'TX1', 'bytes'), 212992)  # retail-sized, wrong selected ring

    def test_terminal_controls_require_exact_observed_loads(self):
        p = 'npu_barrier_reclaimable'
        for path, val in (
            (('terminal', 'observed', p, 'reads', 14, 'value'), 1),
            (('terminal', 'observed', p, 'reads', 14, 'field'), 'drained.WIFI_DMA'),
            (('terminal', 'observed', p, 'result'), 1),
            (('terminal-stale-argument', 'observed', p, 'result'), 1),
            (('terminal-stale-argument', 'epoch_argument'), 1),
            (('terminal-stale-argument', 'observed', p, 'reads', 1, 'value'), 2),
        ):
            with self.subTest(path=path):
                self.reject(2, ('cases', *path), val)
        self.reject(2, ('control_snapshots', 2, 'drain'), 1)
        self.reject(0, ('device_irq',), True)


if __name__ == '__main__':
    unittest.main()
