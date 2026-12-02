"""Synthetic metadata tests only; no test asserts that any live worker has finished."""
from copy import deepcopy
import unittest
import raw_matrix as m


def fixture():
    totals=[6421,6421,6419]
    start=dict(source_lock_sha256=m.LOCK,producer_sha256=m.PRODUCER,profiles=[dict(input_sha256=f'{i+5:064x}') for i in range(3)])
    ref=dict(source_lock_sha256=m.LOCK,raw_firmware_executed=False,positive_total=sum(totals),
             profiles=[dict(profile=i,required_total=n,terminal_sequence=n+21) for i,n in enumerate(totals)])
    rows=[dict(profile=i,marker='result.json',marker_sha256=f'{i+1:064x}',input_sha256=start['profiles'][i]['input_sha256'],
               verified_rpcs=n,sequence=n+21,complete_pool_comparisons=38,complete_positive_profile=True,
               independent_reconstruction=True,firmware_reexecuted_by_verifier=False,hardware=False) for i,n in enumerate(totals)]
    return rows,start,ref


class MatrixMetadata(unittest.TestCase):
    def test_exact_scope(self):
        doc=m.aggregate(*fixture())
        self.assertEqual(doc['positive_rpcs'],19261)
        self.assertFalse(doc['qualifies_newer_lock'] or doc['hardware'] or doc['physical_retirement'])

    def test_terminal_guards(self):
        rows,start,ref=fixture()
        for key,value in [('profile',True),('marker','activation.json'),('marker_sha256','f'),('complete_positive_profile',False),
                          ('independent_reconstruction',False),('verified_rpcs',6420),('sequence',6441),
                          ('complete_pool_comparisons',37),('hardware',True),('input_sha256',rows[1]['input_sha256'])]:
            with self.subTest(key=key):
                bad=deepcopy(rows);bad[0][key]=value
                with self.assertRaises(ValueError):m.aggregate(bad,start,ref)

    def test_missing_duplicate_and_wrong_producer(self):
        rows,start,ref=fixture()
        for bad in (rows[:2],[rows[0],rows[0],rows[2]],[rows[1],rows[0],rows[2]]):
            with self.assertRaises(ValueError):m.aggregate(bad,start,ref)
        other=deepcopy(start);other['producer_sha256']='0'*64
        with self.assertRaises(ValueError):m.aggregate(rows,other,ref)
