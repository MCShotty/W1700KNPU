"""Check the recorded cross-architecture acceptance boundary, without requiring the private build disk."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
PROOF=ROOT/'research/checkpoints/2026-12-03-tx4-rro-close'
spec=importlib.util.spec_from_file_location('tx5_close_receipts',PROOF/'tx5_receipts.py')
receipts=importlib.util.module_from_spec(spec)
spec.loader.exec_module(receipts)


class CloseAcceptance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc=json.loads((PROOF/'CLOSE.json').read_text())

    def test_two_real_detach_receipts(self):
        receipts.held(self.doc['unregister'])
        original=self.doc['bridge_return_codes']['original']
        fixed=self.doc['bridge_return_codes']['corrected']
        self.assertEqual(set(fixed),set(receipts.ERRORS))
        for case,error in receipts.ERRORS.items():
            self.assertEqual(fixed[case],[error,error],case)
        self.assertEqual(original['reply-lost'],[-5,0])
        self.assertEqual(original['pre-doorbell-error'],[-5,0])
        self.assertEqual(self.doc['cases_per_module'],23)
        self.assertFalse(self.doc['world'] or self.doc['hardware'] or self.doc['physical_dma_drains'])

    def test_unacknowledged_close_cannot_be_credited(self):
        rows=deepcopy(self.doc['unregister'])
        next(r for r in rows if r['case']=='reply-lost')['accepted_status_reads']=1
        with self.assertRaisesRegex(ValueError,'accepted status'):receipts.held(rows)

    def test_detach_must_not_release_or_replace_a_token(self):
        for key,value in [('unmaps',1),('retained_skb',False),('bytes',2048)]:
            rows=deepcopy(self.doc['unregister']);rows[0][key]=value
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,'mapping'):receipts.held(rows)

    def test_irq_mask_is_not_a_queue_cleanup(self):
        rows=deepcopy(self.doc['unregister']);rows[0]['events'].append('mt76_npu_queue_cleanup')
        with self.assertRaisesRegex(ValueError,'detach order'):receipts.held(rows)

    def test_pending_firmware_record_must_be_preserved(self):
        rows=deepcopy(self.doc['unregister']);rows[0]['private_ring_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'retained'):receipts.held(rows)
