"""Accounting uses remaining anonymous growth, never cached files or an invented negative headroom."""
import unittest

import producer_env as p


class ResidentGrowth(unittest.TestCase):
    def test_all_four_caps_leave_the_full_reserve(self):
        mib=1<<20
        heads=[p.growth(cap*mib,anon*mib) for cap,anon in [(1536,32),(1024,119),(1024,114),(1024,110)]]
        self.assertEqual(p.link.RESERVE+sum(heads),(2048+1536+3*1024-32-119-114-110)*mib)

    def test_empty_and_full(self):
        self.assertEqual(p.growth(1000,0),1000)
        self.assertEqual(p.growth(1000,1000),0)

    def test_bad_measurements_fail(self):
        for cap,anon in ((0,0),(5,6),(5,-1),(10,True),(False,0)):
            with self.assertRaises(ValueError):p.growth(cap,anon)


if __name__=='__main__':
    unittest.main()
