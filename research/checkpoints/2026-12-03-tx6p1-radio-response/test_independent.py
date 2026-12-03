"""Independent oracles for the externally authored primitives, not model verdicts."""
import itertools
import unittest
from collections import deque

from linear_skb import TxSkbs
from scatter_skb import ScatterSkbs
from skb_queue import GuestSkbQueue
from scatter_audit import audit_scatter
from test_scatter_audit import rows
from test_wm_rx_ring import Fixture


class IndependentContracts(unittest.TestCase):
    def test_fifo_against_deque(self):
        for operations in itertools.product((0,128,256,384,512),repeat=5):
            buf=bytearray(640);ref=deque();head=32
            def write(a,v,n):buf[a:a+n]=v.to_bytes(n,'little')
            def read(a,n):return int.from_bytes(buf[a:a+n],'little')
            write(head,head,8);write(head+8,head,8)
            q=GuestSkbQueue(read,write,head)
            for op in operations:
                before=bytes(buf)
                if not op:
                    self.assertEqual(q.pop(),ref.popleft() if ref else 0)
                elif op in ref or len(ref)==4:
                    with self.assertRaises(ValueError):q.append(op)
                    self.assertEqual(bytes(buf),before)
                else:q.append(op);ref.append(op)
                self.assertEqual(q.validate(),tuple(ref))
                self.assertEqual(read(head+16,4),len(ref))

    def test_skb_refusals_precede_guest_writes(self):
        for cls in (TxSkbs,ScatterSkbs):
            for obj,cpu,dma in ((0,4096,8192),(True,4096,8192),(512,0,8192),(512,4096,0),(512,4097,8192),(512,4096,8193)):
                writes=[]
                def span(*args):return cpu,dma
                t=cls(lambda n:obj,span,lambda a,n:0,lambda *args:writes.append(args))
                with self.assertRaises(ValueError):t.allocate(68 if cls is TxSkbs else 192)
                self.assertFalse(writes)

    def test_rx_completion_requires_distinct_live_storage_and_a_posted_slot(self):
        for fault in ('occupancy','entries'):
            f=Fixture()
            if fault=='occupancy':
                f.put(f.q['q']+52,4,2)  # Tail 511 and head 0 describe just one slot.
            else:
                f.q['entry']=f.cpu_page-40*511
                f.host[f.q['entry']]=bytearray(512*40)
                f.put(f.q['q']+16,8,f.q['entry'])
                f.put(f.cpu_page,8,f.cpu_page)
                f.put(f.cpu_page+16,8,f.dma_page)
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                f.complete()
            self.assertFalse(f.log)

    def test_no_ring_reuse_without_consumption(self):
        payload=b'abcdefghijklmnop'
        with self.assertRaises(ValueError):
            audit_scatter(payload,rows(payload),first_slot=3,ring_size=4,target=0x900000,max_chunk=4)

    def test_rx_offset_does_not_read_struct_padding(self):
        f=Fixture()
        f.put(f.q['q']+63,1,0xa5)
        self.assertEqual(f.complete()['length'],44)
        self.assertEqual(f.read(f.q['q']+63,1),0xa5)
