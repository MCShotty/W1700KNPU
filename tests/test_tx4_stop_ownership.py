"""Warm test storage must never cover the real loader request or a partially mapped page."""
from pathlib import Path
import sys
import unittest

HERE=Path(__file__).resolve().parents[1]/'research/checkpoints/2026-12-03-tx4-stop-ownership'
sys.path.insert(0,str(HERE))
from fixture_layout import SIZES,choose


class WarmLayout(unittest.TestCase):
    defaults=(0x41000000,0x41100000,0x41200000,0x41300000,0x41400000,
              0x41500000,0x41600000,0x42000000,0x42100000,0x43000000)

    def test_relocates_all_scratch_away_from_published_mailbox(self):
        real=[(0x42000000,0x42000fff,3),(0x43000000,0x43001fff,3)]
        offset,layout=choose(iter(real),self.defaults)
        self.assertEqual(offset,0x08000000)
        self.assertEqual(layout,tuple(a+offset for a in self.defaults))
        self.assertFalse(any(a<=hi and lo<a+n for a,n in zip(layout,SIZES) for lo,hi,_ in real))

    def test_inclusive_boundary(self):
        a=self.defaults[0]
        self.assertEqual(choose([(a+SIZES[0],a+SIZES[0]+4095,3)],self.defaults)[0],0)
        self.assertNotEqual(choose([(a+SIZES[0]-1,a+SIZES[0],3)],self.defaults)[0],0)

    def test_full_or_malformed_layout_is_rejected(self):
        for args in (([(0x40000000,0x7fffffff,3)],self.defaults),
                     ([],self.defaults[:-1]),([],(1,*self.defaults[1:])),
                     ([],(self.defaults[1],*self.defaults[1:]))):
            with self.assertRaises(ValueError):choose(*args)
