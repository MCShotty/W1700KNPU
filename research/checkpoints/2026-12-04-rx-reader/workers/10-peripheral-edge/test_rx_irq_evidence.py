"""Offline regressions using projections of s1/s4; no generated latch assertions."""
import unittest

from rx_irq_evidence import NATIVE_S8, classify


def s1_projection():
    setup = [
        dict(cell='indication_ack', cell_address=0x3E904610, observed_at_anchor=0x2000A050,
             linux_index=3, command='WLAN_FUNC_SET_WAIT_TX_RING_PCIE_ADDR', register='MT_RRO_ACK_SN_CTRL'),
        dict(cell='indication_regs', cell_address=0x3E902A9C, observed_at_anchor=0x2000A040,
             linux_index=8, command='WLAN_FUNC_SET_WAIT_PCIE_ADDR', register='MT_RXQ_RRO_IND_RING_BASE'),
    ]
    trials = []
    # Preserve all stores and the binding reads. Unrelated decoder reads are omitted.
    for head, consumer, cursor in [(37, 31, 32), (511, 1535, 0)]:
        events = [['s', 0x8400C934, 0x3E904590, 1, 0]] if head == 511 else []
        events += [
            ['r', 0x8400C494, 0x3E904610, 4, 0x2000A050],
            ['s', 0x8400C4A0, 0x2000A050, 4, 0x04150400],
            ['s', 0x8400C4A8, 0x3E901FD4, 4, cursor],
            ['r', 0x8400C4BA, 0x3E903908, 1, 127],
            ['s', 0x8400C4C8, 0x3E903908, 1, 128],
            ['r', 0x8400C4DE, 0x3E902A9C, 4, 0x2000A040],
            ['s', 0x8400C4E0, 0x2000A048, 4, consumer],
            ['s', 0x8400C4E6, 0x3E903908, 1, 0],
        ]
        cap = dict(entry=0x8400C284, space='bus', rc=0, returned=True, physical=False, events=events)
        trials.append(dict(head=head, capture=cap, retired=[r for r in events if r[0] == 's']))
    return dict(physical=False, electrical_irq_observed=False, drain=False,
                setup=dict(bindings=setup), trials=trials)


def s4_projection():
    spis = [118, 119, 120, 121, 122, 123, 125, 103, 109, 113, 117, 134, 135, 136, 137]

    def entries(spis):
        return [dict(cells=[0, spi, 4], hwirq=spi+32, rc=0, trigger=4) for spi in spis]

    resource = [0, 0x1e900000, 0, 0x313000]
    virqs = [701, 449, 883, 607, 731, 509]
    return dict(
        physical=False, wire_delivery_observed=False, drain=False,
        retail=dict(entries=entries(spis), regs=[0, 0x1e800000, 0, 0x78000]+resource),
        selected=dict(entries=entries(spis[6:]+spis[:6]), regs=resource),
        provider=dict(indices=[9, 10, 11, 12, 13, 14], slot_offset=528, virqs=virqs,
                      stores=[[4*i, v] for i, v in enumerate(virqs)],
                      registrations=[[701, 285276432, 1073757672], [449, 285276432, 1073757800]]),
        retail_driver=dict(physical_delivery=False, callbacks_installed=False, physical_resource=0x1e900000,
                           irq_slots=[[40+4*i, v] for i, v in enumerate(virqs)], lookups=virqs,
                           registered=[[701, 112, 'rxdone0'], [449, 32, 'rxdone1']],
                           register_writes=[[52, 65536], [56, 131072], [48, 65536], [48, 131072]]),
        rx=[dict(rx=i, alternate_virq=v, gic_intid=150+i, regmap_bit=16+i, retail_dt_index=i,
                 selected_dt_index=9+i, spi=118+i, trigger=4) for i, v in enumerate(virqs[:2])],
        mixed_layout=dict(board_run=False, selected_indices=[9, 10], retail_hwirqs=[145, 149]),
    )


class RxIrqEvidenceTest(unittest.TestCase):
    def test_radio_binding_and_source_only_store(self):
        # The evidence-reader's numbered listing format is also accepted.
        native = '\n'.join(f'{i}: {line}' for i, line in enumerate(NATIVE_S8.splitlines(), 1))
        out = classify(s1_projection(), s4_projection(), native)
        radio = out['radio']
        self.assertEqual([len(t['stores']) for t in radio['trials']], [5, 6])
        for trial, consumer in zip(radio['trials'], (31, 1535)):
            port_rows = [(r['pc'], r['address'], r['value'], r['kind'])
                         for r in trial['stores'] if r['kind'].startswith('radio_')]
            self.assertEqual(port_rows, [
                ('0x8400c4a0', '0x2000a050', 0x04150400, 'radio_ack_sn'),
                ('0x8400c4e0', '0x2000a048', consumer, 'radio_indication_consumer'),
            ])
            # Actual radio ACK word carries bit 16: data alone cannot identify a latch set.
            self.assertEqual(port_rows[0][2] & 0x30000, 0x10000)
        self.assertEqual([(s['pc'], s['cell'], s['bound_address'], s['recorded_cpu_store'])
                          for s in radio['port_sites']], [
            ('0x8400c412', '0x3e904610', '0x2000a050', False),
            ('0x8400c4a0', '0x3e904610', '0x2000a050', True),
            ('0x8400c4e0', '0x3e902a9c', '0x2000a048', True),
        ])
        anchors = out['offline_trace_anchors']
        self.assertEqual(anchors['indication_input']['base_cell'], '0x3e902aa0')
        self.assertEqual(anchors['software_queue_candidate']['base_cell'], '0x3e901f3c')
        self.assertEqual(anchors['software_queue_candidate']['state_store'], '0x8400c976')

    def test_host_clear_mask_index_and_route_do_not_supply_setters(self):
        out = classify(s1_projection(), s4_projection())
        host = out['host']
        self.assertEqual([(r['address'], r['value'], r['kind']) for r in host['retail_cpu_stores']], [
            ('0x1ec0d034', 1 << 16, 'mask_program'), ('0x1ec0d038', 1 << 17, 'mask_program'),
            ('0x1ec0d030', 1 << 16, 'ack_clear_intent'), ('0x1ec0d030', 1 << 17, 'ack_clear_intent'),
        ])
        self.assertEqual(out['rx_publication']['rx_indices'], ['0x1ec0d188', '0x1ec0d198'])
        self.assertEqual([(r['regmap_bit'], r['selected_dt_index'], r['retail_dt_index'], r['spi'],
                           r['gic_intid'], r['alternate_virq']) for r in host['routes']], [
            (16, 9, 0, 118, 150, 701), (17, 10, 1, 119, 151, 449),
        ])
        self.assertEqual(host['mixed_layout']['retail_hwirqs'], [145, 149])
        self.assertIs(host['mixed_layout']['board_run'], False)
        self.assertEqual(out['latch']['independently_evidenced_sources'], {'16': [], '17': []})

    def test_incomplete_port_proof_rejected(self):
        bindings = s1_projection()
        cap = bindings['trials'][0]['capture']
        cap['events'] = [r for r in cap['events'] if r[1] != 0x8400C494]
        with self.assertRaisesRegex(ValueError, 'no matching pointer/address proof'):
            classify(bindings, s4_projection())

    def test_mixed_layout_rejected_as_selected(self):
        route = s4_projection()
        route['selected']['entries'] = route['retail']['entries']
        with self.assertRaisesRegex(ValueError, 'RX route join failed'):
            classify(s1_projection(), route)


if __name__ == '__main__':
    unittest.main()
