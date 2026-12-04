#!/usr/bin/env python3
"""python -B test_qualify_stage_linux.py                 # stdlib-only plan tests
STAGE_LIVE=1 python -B test_qualify_stage_linux.py       # real fixture integration

For the live test use the existing checkpoint import paths for stage_guest,
stage_build, many_linux and their dependencies, including qualify_many from
npu-api-workers/workers/11-seven-fragment-linux. It needs the project's ARM64
build inputs/toolchain and Unicorn. Publication and Host build use scratch
subdirectories; nothing is installed. To get the report rather than test it,
call run(pairs[0], pairs[2], host) on the same inputs used below.
"""
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import qualify_stage_linux as handoff


def wraps(g, n):
    _, head, stage, ind, _ = g
    return ind == 1535, stage+n >= 128, head+n >= 512


class Plan(unittest.TestCase):
    def test_independent_geometry_marker_and_retry(self):
        want = {(False, False, False), (True, False, False), (False, True, False),
                (False, False, True), (True, True, True)}
        rows = handoff.matrix()
        self.assertEqual(len(rows), 60)
        for n in (2, 5, 7):
            for m in (0, 1):
                for busy in (False, True):
                    self.assertEqual({wraps(g, n) for g, k, j, b in rows if (k, j, b) == (n, m, busy)}, want)
        for (_, head, _, _, _), n, _, busy in rows:
            if busy:
                self.assertNotIn((head+n+1)%512, {(head+j)%512 for j in range(n)})

    def test_jal_x0_target(self):
        insn = int.from_bytes(handoff.redirect(), 'little')
        self.assertEqual(insn & 0xfff, 0x06f)
        displacement = (insn>>31)*-0x100000 | (insn>>12 & 0xff)*0x1000 | (insn>>20 & 1)*0x800 | (insn>>21 & 1023)*2
        self.assertEqual(handoff.SITE+displacement, 0x84054b00)


@unittest.skipUnless(os.environ.get('STAGE_LIVE') == '1', 'set STAGE_LIVE=1 for the unmodified project fixtures')
class Live(unittest.TestCase):
    def test_native_handoff(self):
        from stage_build import published
        from many_linux import Host

        with TemporaryDirectory(dir='/dev/shm') as scratch:
            pub, linux = Path(scratch)/'pub', Path(scratch)/'linux'
            pub.mkdir()
            linux.mkdir()
            pairs, _proof = published(pub)
            host = Host(linux)
            with self.assertRaisesRegex(handoff.HandoffError, 'selected live pair'):
                handoff.run(pairs[2], pairs[0], host)
            with self.assertRaisesRegex(handoff.HandoffError, 'new staging JAL'):
                handoff.run(pairs[0], pairs[0], host)
            report = handoff.run(pairs[0], pairs[2], host)

        self.assertFalse(any(report[k] for k in ('physical', 'irq_injected', 'mac80211_acceptance',
                                                  'drain_observed', 'installable')))
        self.assertEqual(report['linux']['copy_functions']['skb_copy_bits']['entry'], host.copy['skb_copy_bits'][0])
        self.assertEqual(len(report['trials']), 60)
        payloads = {}
        for row in report['trials']:
            n, busy, head = row['n'], row['busy'], row['head']
            with self.subTest(case=row['case'], n=n, busy=busy, marker=row['marker']):
                selected, new = (row['native'][k] for k in ('selected', 'new'))
                self.assertEqual(selected['path'], (handoff.SITE,))
                self.assertEqual(new['path'], (handoff.SITE, handoff.BRIDGE, handoff.RESUME))
                for native in (selected, new):
                    self.assertEqual([ret for _, ret in native['returns']], [0]*(n-1)+([-1, 0] if busy else [0]))
                    self.assertEqual(native['busy_slot'], (head+n+1)%512 if busy else None)
                skb = row['skb']
                self.assertEqual((skb['bytes'], skb['fragments'], skb['next_tail'], skb['frontier']),
                                 (1768, n-1, (head+n)%512, 'ieee80211_rx_list'))
                self.assertEqual([p['prefix'] for p in row['retained']], list(range(n)))
                for k, partial in enumerate(row['retained']):
                    self.assertEqual((partial['queued'], partial['frontier'], partial['trace'][-1]),
                                     (n, 'mt76_npu_fill_rx_queue', ('ctrl', k)))
                payloads.setdefault((row['case'], n, busy), {})[row['marker']] = skb['sha256']
        for hashes in payloads.values():
            self.assertNotEqual(hashes[0], hashes[1])


if __name__ == '__main__':
    unittest.main()
