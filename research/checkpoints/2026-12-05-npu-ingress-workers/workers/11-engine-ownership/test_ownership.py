"""Independent witness and non-substitution tests against the actual catalogue.

From the project root: python3 -B -m unittest discover -s /path/to/proposal
Or set W1700K_PROJECT_ROOT to the project root. No fallback mock receipts.
"""
from copy import deepcopy
import os
import unittest

from verify_ownership import VerificationError, load_graph, read_receipts, verify


class OwnershipAgainstProject(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.graph = load_graph()
        cls.receipts = read_receipts(os.environ.get('W1700K_PROJECT_ROOT', '.'))

    def refuse(self, candidate, pattern):
        with self.assertRaisesRegex(VerificationError, pattern):
            verify(candidate, self.receipts)

    def test_actual_receipt_audit(self):
        report = verify(self.graph, self.receipts)
        self.assertEqual(report['verification'], 'named_receipt_consistency_only')
        self.assertEqual(report['sources'], [f's{i}' for i in range(1, 9)])
        self.assertFalse(report['platform_retirement_proven'])
        self.assertFalse(report['reclaimable_proven'])
        self.assertEqual(report['pending_tx_owner'], 'retain')

    def test_cpu_stop_cuts_kick_but_is_not_radio_stop_or_retirement(self):
        cut = self.receipts['s7']['first_doorbell']
        active, stop = cut['active'], cut['stopped']
        self.assertEqual((active['producer'], stop['producer'], stop['consumer']), (1, 0, 0))
        self.assertEqual((stop['admission'], stop['stop'], stop['queue_returns']), (-108, -95, [0]))
        self.assertEqual(stop['provider_writes'], [])
        self.assertEqual(active['owner'], stop['owner'])
        self.assertEqual(stop['owner']['token'], 8192)
        self.assertIs(stop['retired'], False)
        claim = deepcopy(self.graph)
        claim['edges']['mac_ingress'].update(owner='host_cpu', **{'from': 'host_cpu'})
        self.refuse(claim, r'graph\.edges\.mac_ingress\.owner')

    def test_matching_worker_park_and_status_are_not_domain_retirement(self):
        case = self.receipts['s3']['cases']['first-status']['observed']
        self.assertEqual(case['npu_barrier_workers_parked']['result'], 1)
        reclaim = case['npu_barrier_reclaimable']
        self.assertEqual(reclaim['result'], 0)
        self.assertEqual((reclaim['reads'][-1]['field'], reclaim['reads'][-1]['value']), ('drained.INGRESS', 0))
        snap = self.receipts['s7']['modes']['busy']['second_status']
        self.assertEqual([snap[k] for k in ('generation', 'parked', 'drained', 'ready', 'armed', 'released')],
                         [1, 255, 0, 0, 0, 0])
        claim = deepcopy(self.graph)
        claim['edges']['adapter_retire']['platform_generation_observable'] = True
        self.refuse(claim, r'graph\.edges\.adapter_retire\.platform_generation_observable')
        claim = deepcopy(self.graph)
        claim['barrier_domains']['COPY']['predicate_read'] = 'zero'
        self.refuse(claim, r'graph\.barrier_domains')

    def test_stale_argument_does_not_even_reach_park_or_drain(self):
        case = self.receipts['s3']['cases']['terminal-stale-argument']
        self.assertEqual(case['epoch_argument'], 2)
        for fn in ('npu_barrier_workers_parked', 'npu_barrier_reclaimable'):
            with self.subTest(fn=fn):
                hit = case['observed'][fn]
                self.assertEqual(hit['result'], 0)
                self.assertEqual([(x['field'], x['value']) for x in hit['reads']], [('fault', 0), ('request', 1)])

    def test_pdma_or_qdma_idle_cannot_be_substituted_for_adapter_owner(self):
        pdma = self.receipts['s5']['stock']['pdma_stop']
        self.assertEqual((pdma['pci_bar_idle_register'], pdma['busy_mask']), ('0xd7044', 1))
        self.assertEqual((pdma['idle_return'], pdma['missing_accessor_can_return']), (0, 0))
        self.assertIs(pdma['timeout_still_runs_interrupt_shutdown'], True)
        self.assertEqual(self.receipts['s6']['host']['qdma_busy_mask'], '0xa')
        modes = self.receipts['s7']['modes']
        for mode, expected in [('forced', (-95, 1, 0)), ('busy', (-110, 101, 101)), ('l1', (-22, 1, 0))]:
            with self.subTest(mode=mode):
                hold = modes[mode]['hold']
                self.assertEqual((hold['rc'], hold['busy_reads'], hold['waits']), expected)
                self.assertTrue(hold['retained'])
                self.assertFalse(hold['txfree'])
        for other_actor in ('external_wfdma', 'qdma'):
            with self.subTest(other_actor=other_actor):
                claim = deepcopy(self.graph)
                claim['edges']['adapter_retire'].update(owner=other_actor, **{'from': other_actor})
                self.refuse(claim, r'graph\.edges\.adapter_retire\.owner')

    def test_geometry_and_posted_tail_are_not_ownership_return(self):
        s4 = self.receipts['s4']
        self.assertTrue(s4['r7_valid_geometry'])
        self.assertIs(s4['hardware'], False)
        self.assertEqual(s4['retail_tx1_count'], 1024)
        pkt = self.receipts['s7']['packet']
        self.assertEqual(pkt['provider_index_register'], s4['r7']['TX1']['regmap_offset'])
        self.assertEqual((pkt['producer'], pkt['consumer']), (1, 0))
        self.assertFalse(pkt['completed'])
        claim = deepcopy(self.graph)
        claim['edges']['adapter_retire']['platform_retirement'] = 'observed'
        self.refuse(claim, r'graph\.edges\.adapter_retire\.platform_retirement')

    def test_deinit_reply_and_qdma_cleanup_do_not_merge_ppe_and_qdma(self):
        ppe = self.receipts['s6']
        self.assertEqual(ppe['firmware']['reply_constant'], 1)
        self.assertTrue(ppe['host']['ppe_result_discarded'])
        self.assertTrue(ppe['host']['qdma_timeout_reaches_tx_cleanup'])
        self.assertFalse(ppe['physical_ppe_tunnel_drain_proven'])
        self.assertFalse(ppe['physical_qdma_retirement_proven'])
        claim = deepcopy(self.graph)
        claim['edges']['ppe_tunnel_retire'].update(owner='qdma', **{'from': 'qdma'})
        self.refuse(claim, r'graph\.edges\.ppe_tunnel_retire\.owner')

    def test_irq_ack_can_precede_reassertion_despite_host_joins(self):
        j = self.receipts['s7']
        irq = j['modes']['irq']['hold']
        events = irq['irq_events']
        ack = ['w1c', 3199024, 131072, 131072, 0]
        reassert = ['injected-reassertion', 3199024, 65536]
        self.assertLess(events.index(ack), events.index(reassert))
        self.assertEqual(irq['late_status'], 65536)
        for held, line in [('held0', 70), ('held1', 71)]:
            window = j['modes'][held]['joint']['window']
            self.assertLess(window.index(['wait', line]), window.index(['joined', line]))
        self.assertFalse(j['device_irq'])
        claim = deepcopy(self.graph)
        claim['edges']['irq_publication'].update(owner='host_irq', **{'from': 'host_irq'})
        self.refuse(claim, r'graph\.edges\.irq_publication\.owner')

    def test_equal_wire_does_not_authorize_q9_or_predecessor_identity(self):
        j = self.receipts['s7']
        ppe = self.receipts['s6']
        self.assertEqual(j['wire'], j['compared_tx6p2'])
        self.assertNotEqual(j['boot']['constructor'], j['boot']['predecessor_constructor'])
        self.assertFalse(ppe['host']['same_as_newly_linked_candidate_proven'])
        # A wrong CODE ID is ordinary metadata test data, not a new run.
        q9 = next(v for k, v in ppe['firmware']['inputs'].items() if k.endswith('/pair/CODE.bin'))
        mutated = dict(self.receipts)
        mutated['s7'] = deepcopy(j)
        mutated['s7']['boot']['selected']['code'] = q9
        mutated['s7']['bundle']['raw']['code'] = q9
        self.assertEqual(mutated['s7']['wire'], j['wire'])
        with self.assertRaisesRegex(VerificationError, r's7\.boot\.selected\.code'):
            verify(self.graph, mutated)


if __name__ == '__main__':
    unittest.main()
