import unittest

from stream_witness import verify
from wm_plan import inspect_image


class IndependentStream(unittest.TestCase):
    def test_wrap_is_a_doorbell_transition_even_if_the_stream_stops_there(self):
        for n in (4,5,7,16,128):
            post=lambda i:dict(slot=i%n,skb=i+1,dma=(i+1)*16,length=16,sha256='a'*64)
            first=post(0);steps=[];old=first
            for i in range(1,4*n+1):
                new=post(i)
                steps.append(dict(post=new,consumer=i%n,tail=i%n,queued=1,
                                  unmaps=[[old['dma'],16]],frees=[old['skb']],cleared=[old['slot']]))
                if (i+1)%n in (0,1):
                    result=verify([first],steps,ring_size=n)
                    self.assertEqual((result['wraps'],result['retired'],result['retained']),
                                     ((i+1)//n,i,1))
                old=new

    def test_plan_cannot_change_under_the_hasher(self):
        record=bytearray(40);record[20]=1
        trailer=bytearray(36);trailer[2]=1
        image=bytearray(b'x')+record+trailer
        self.assertEqual(inspect_image(bytes(image))['payload_bytes'],1)
        with self.assertRaises(ValueError):inspect_image(image)
