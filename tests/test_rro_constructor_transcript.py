"""Test the transcript decoder with synthetic protocol fields, not firmware evidence."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest

PATH=Path(__file__).resolve().parents[1]/'research/checkpoints/2026-12-04-rro-constructor/audit.py'
spec=importlib.util.spec_from_file_location('rro_constructor_audit_for_test',PATH)
audit=importlib.util.module_from_spec(spec);spec.loader.exec_module(audit)
IDENT=list(range(9))+[0]


def transcript():
    rows=[[i+1,'',7,''] for i in range(31)]
    def entry(op,body):
        serial=len(rows)+1;a=[63,2,0x3151524e,1,256,serial-6,op,0]+IDENT+body
        a.extend([0]*(64-len(a)));p=struct.pack('<64I',*a)
        rows.append([serial,p.hex(),7,(p[:8]+b'NRR1'+p[12:]).hex()])
    entry(1,[0x83000000]);dma=0x831c0000
    for slot in range(139):
        role,i=(0,slot) if slot<2 else (1,slot-2) if slot<130 else (2,slot-130) if slot<138 else (5,0)
        n=8192 if slot==138 else 65536
        entry(2,[slot,role,i,n,dma-0x3a000000,0,dma,0])
        if role in (1,5):
            ordinal=128 if role==5 else i
            entry(3,[ordinal,ordinal+1,int(role==5),i,dma])
        dma+=n
    entry(4,[]);return rows


class TranscriptTests(unittest.TestCase):
    def test_full_and_prefix(self):
        rows=transcript();old=rows[:36]
        result=audit.audit(rows,old,True)
        self.assertEqual((result['extents'],result['publications'],result['hardware_ack']),(139,129,True))
        self.assertEqual(result['bytes'],138*65536+8192)
        self.assertFalse(audit.audit(rows[:-1],old,False)['hardware_ack'])
        with self.assertRaisesRegex(ValueError,'Incomplete'):audit.audit(rows[:-1],old,True)

    def test_records_must_match_the_published_extent(self):
        rows=transcript();old=rows[:36]
        request=list(struct.unpack('<64I',bytes.fromhex(rows[37][1])));request[22]+=65536
        p=struct.pack('<64I',*request);rows[37][1]=p.hex();rows[37][3]=(p[:8]+b'NRR1'+p[12:]).hex()
        with self.assertRaisesRegex(ValueError,'publication identity'):audit.audit(rows,old,True)

    def test_first_journal_accounts_for_the_whole_abi(self):
        rows=transcript()[:36];raw=bytearray(30356)
        struct.pack_into('<6I',raw,0,0x314f5252,0,1,3,1,1)
        raw[60:276]=bytes.fromhex(rows[31][1])[32:248]
        for i,(role,index) in enumerate(((0,0),(0,1),(1,0))):
            dma=0x831c0000+i*65536
            struct.pack_into('<7I',raw,276+i*28,role,index,65536,dma-0x3a000000,0,dma,0)
        struct.pack_into('<3I',raw,4168,1,1,7)
        struct.pack_into('<I',raw,4724,1)
        for i in range(1025):struct.pack_into('<I',raw,5756+24*i,1)
        self.assertEqual(audit.expected_journal(rows),hashlib.sha256(raw).hexdigest())

    def test_hardware_ack_cannot_be_substituted_for_session_publication(self):
        rows=transcript();old=copy.deepcopy(rows[:36]);rows[-2],rows[-1]=rows[-1],rows[-2]
        with self.assertRaisesRegex(ValueError,'Uncorrelated'):audit.audit(rows,old,True)

    def test_reset_admission_with_no_mcu_completion(self):
        base=transcript();rows=list(base)
        for op,body in ((5,[9,1,130,3,9,0,0,0]),(6,[9,1,130]),(8,[1,131])):
            serial=len(rows)+1;v=[63,2,0x3151524e,1,256,serial-6,op,0]+IDENT+body
            v.extend([0]*(64-len(v)));p=struct.pack('<64I',*v)
            rows.append([serial,p.hex(),7,(p[:8]+b'NRR1'+p[12:]).hex()])
        self.assertEqual([x[1] for x in audit.audit_reset(rows,base,9)],[5,6,8])
        self.assertEqual(len({audit.expected_journal(rows[:i]) for i in (301,302,303,304)}),4)
        with self.assertRaisesRegex(ValueError,'Wrong reset'):audit.audit_reset(rows,base,8)
        with self.assertRaisesRegex(ValueError,'Extra'):audit.audit_reset(rows+[rows[-1]],base,9)


if __name__=='__main__':unittest.main()
