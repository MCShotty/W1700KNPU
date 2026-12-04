#!/usr/bin/env python3
"""Portable receipt/oracle tests: python3 -B test_stage_boot.py -v (no boot)."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import stage_boot as sb


class ReceiptTests(unittest.TestCase):
    def test_canonical_exclusive_write_and_exact_compare(self):
        with TemporaryDirectory() as d:
            p = Path(d) / 'receipt.json'
            data = {'stage_hits': {'linked_body': 0, 'detour': 0}, 'data_published': 'abc'}
            sb.receipt(p, data, write=True)
            raw = p.read_bytes()
            self.assertEqual(raw, b'{\n  "data_published": "abc",\n  "stage_hits": {\n'
                                  b'    "detour": 0,\n    "linked_body": 0\n  }\n}\n')
            sb.receipt(p, dict(reversed(list(data.items()))))
            with self.assertRaisesRegex(ValueError, 'receipt changed'):
                sb.receipt(p, dict(data, data_published='abd'))
            with self.assertRaises(FileExistsError):
                sb.receipt(p, {}, write=True)
            self.assertEqual(p.read_bytes(), raw)

    def test_copy_delta_and_jal_x0(self):
        base = 0x84000000
        old = bytes(sb.ENTRY - base + 32)
        data = bytearray(old)
        s, e = sb.SITE - base, sb.ENTRY - base
        jump, section = bytes.fromhex('6f60245e'), b'linked body'
        data[s:s+4] = jump
        data[e:e+len(section)] = section
        self.assertEqual(sb.stage_delta(old, bytes(data), base, section), jump)
        self.assertTrue(sb.jump_to(bytes.fromhex('6f903bb2'), sb.ENTRY+0x14, sb.RESUME))
        self.assertFalse(sb.jump_to(bytes.fromhex('ef60245e'), sb.SITE, sb.ENTRY))  # JAL ra
        for pc in (sb.STARTUP, sb.OUTER, sb.RESUME, 0x8400c284, e+base+1):
            with self.subTest(pc=hex(pc)), self.assertRaisesRegex(ValueError, 'just the detour'):
                corrupt = bytearray(data)
                corrupt[pc-base] ^= 1
                sb.stage_delta(old, bytes(corrupt), base, section)

    def test_live_data_not_raw_or_predecessor(self):
        sb.check_live_data(4, b'raw0R', b'liveR', b'raw0C', b'liveC')
        for bad in (b'raw0C', b'liveR', b'elseC', b'live?'):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, 'matched stage descriptor'):
                sb.check_live_data(4, b'raw0R', b'liveR', b'raw0C', bad)

    @staticmethod
    def trace_fixture():
        poll, startup_body, outer_body = 0x840400b2, 0x84045000, 0x84045100
        cells = {'state': [0x3e906000, 4], 'parked': [0x3e906020, 4], 'admission': [0x3e906104, 4],
                 'ready': [0x3e9046f0, 4]}
        sites = {'startup': dict(site=0x8400e440, target=startup_body),
                 'outer': dict(site=0x8400e4d4, target=outer_body)}
        before = dict(state=1, parked=0, admission=0, ready=0)
        t = dict(hart=3, stopped_pc=poll, cells=cells, sites=sites, before=before, after=dict(before, parked=1),
                 pcs=[['worker-entry', 0x8400e3fc, 2, before], ['startup-site', 0x8400e440, 4, before],
                      ['startup-body', startup_body, 4, before], ['barrier-poll', poll, 2, before]],
                 access=[['read', poll, 0x3e906000, 4, 1], ['write', poll+2, 0x3e906020, 4, 1]],
                 not_taken={k: [pc, 0] for k, pc in sb.not_taken(sites).items()})
        return t, dict(hart=3, startup_site='0x8400e440', parked=1, pc=hex(poll))

    def test_hart3_route_and_observed_park(self):
        t, worker = self.trace_fixture()
        sb.check_trace(t, worker)
        broken = deepcopy(t)
        del broken['pcs'][2]  # A final PC and parked flag alone are not a direct trace.
        with self.assertRaisesRegex(ValueError, 'direct hart3'):
            sb.check_trace(broken, worker)
        broken = deepcopy(t)
        broken['not_taken']['outer_site'][1] = 1
        with self.assertRaisesRegex(ValueError, 'outer/work path'):
            sb.check_trace(broken, worker)
        broken = deepcopy(t)
        broken['access'].pop()  # Snapshot alone is not evidence of the park store.
        with self.assertRaisesRegex(ValueError, 'barrier accesses'):
            sb.check_trace(broken, worker)
        broken = deepcopy(t)
        broken['access'].append(['write', sb.STARTUP, 0x3e9046ef, 2, 0])
        with self.assertRaisesRegex(ValueError, 'protected cell'):
            sb.check_trace(broken, worker)

    def test_exact_denials_and_stable_all8(self):
        rows = [dict(flags=3, callbacks=[], returned_stack='0x84020e00', words=words,
                     reads=[{'offset': 0, 'size': 4}, {'offset': 4, 'size': 4}, {'offset': 8, 'size': 4}])
                for words in ([16, 1, 1536], [18, 1, 1024], [26, 1, 512])]
        samples = [dict(parked=[1]*8, admission=0) for _ in range(5)]
        sb.check_strict(rows, samples)
        changed = deepcopy(rows)
        changed[0]['reads'][1]['size'] = 2
        with self.assertRaisesRegex(ValueError, 'Strict native denial'):
            sb.check_strict(changed, samples)
        samples[-1]['parked'][7] = 0
        with self.assertRaisesRegex(ValueError, 'not stable'):
            sb.check_strict(rows, samples)


if __name__ == '__main__':
    unittest.main()
