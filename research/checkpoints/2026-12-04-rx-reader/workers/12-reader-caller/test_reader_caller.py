from hashlib import sha256
import os
import struct
import unittest
from unittest.mock import patch

import reader_caller as c


WINDOW = bytes.fromhex('9c40 99cb eff06fcf 65dd 93070971 fd17 3ece f5ff 9c40 fdf7')
SELECTED_SIZE = 1_099_244  # host's selected-loader observation, not an extraction cap


def deposit(buf, pc, raw):
    buf[pc-c.CODE:pc-c.CODE+len(raw)] = raw


def jal(pc, target):
    d = (target-pc) & 0x1fffff
    w = (d>>20)<<31 | (d>>1&0x3ff)<<21 | (d>>11&1)<<20 | d&0xff000 | 0xef
    return struct.pack('<I',w)


def layout_control():
    # Synthetic size/layout control only, never presented as firmware or executed.
    buf = bytearray(SELECTED_SIZE)
    deposit(buf, c.WORKER, b'\x01\x00'*86)
    for pc in c.WIDE:
        deposit(buf, pc, b'\x13\x00\x00\x00')
    deposit(buf, 0x8400cd2e, bytes.fromhex('97848fba 9384249c 17878fba 1307679b'))
    deposit(buf, 0x8400cd3e, bytes.fromhex('9c40 fddf 1c43 eddf'))
    deposit(buf, 0x8400cd82, bytes.fromhex('1304703e 02c8 0969'))
    deposit(buf, 0x8400cd8a, WINDOW)
    return buf


class Extract(unittest.TestCase):
    def test_fixed_native_span_on_loader_sized_input(self):
        buf = layout_control()
        # A real JAL encoding outside the function is deliberately ignored.
        offsite = 0x8400cd00
        other = jal(offsite, c.READER)
        self.assertEqual(c.jump(offsite,int.from_bytes(other,'little'),4),(1,c.READER))
        deposit(buf,offsite,other)
        with patch.object(c,'insn',wraps=c.insn) as read:
            site, = c.references(buf)
        addresses = [args.args[1] for args in read.call_args_list]
        self.assertEqual((len(addresses),addresses[0],addresses[-1]),(62,0x8400cd1a,0x8400cdc4))
        self.assertNotIn(0x8400cd90,addresses)  # second halfword of JAL
        self.assertTrue(all(0x8400cd1a <= a < 0x8400cdc6 for a in addresses))
        self.assertEqual((site.link,site.resume),(0x8400cd8e,0x8400cd92))
        self.assertEqual(site.describe(buf)['window'],WINDOW.hex())

    def test_no_fallback_on_bad_bounds_layout_or_anchor(self):
        buf = layout_control()
        with self.assertRaisesRegex(ValueError,'Missing caller text'):
            c.references(buf[:0xcdc5])
        for pc,raw,msg in ((c.CALL,b'\x01\x00','Different caller layout'),
                           (c.RESUME,bytes.fromhex('65fd'),'Different caller instruction'),
                           (0x8400cd7e,jal(0x8400cd7e,c.READER),'Different original link')):
            with self.subTest(pc=hex(pc)):
                changed = bytearray(buf)
                deposit(changed,pc,raw)
                with self.assertRaisesRegex(ValueError,msg):
                    c.references(changed)

    def test_control_edges_from_known_encodings(self):
        self.assertEqual(c.jump(0x8400cd8e,0xcf6ff0ef,4),(1,0x8400c284))
        self.assertEqual(c.branch(0x8400cd92,0xdd65,2),('eq',10,0,0x8400cd8a))
        self.assertEqual(c.branch(0x8400cd8c,0xcb99,2),('eq',15,0,0x8400cda2))
        self.assertEqual(c.branch(0x8400cd9c,0xfff5,2),('ne',15,0,0x8400cd98))
        self.assertEqual(c.branch(0x8400cda0,0xf7fd,2),('ne',15,0,0x8400cd8e))


@unittest.skipUnless(os.getenv('NATIVE_REPO') or os.getenv('RX_TEST_VIEWS'), 'supply real selected loader inputs')
class SelectedPublished(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if home := os.getenv('RX_TEST_VIEWS'):
            from test_views import read_views
            from reader_guest import r
            selected=read_views(home)[0][0]
            cls.code, cls.data, cls.r = *selected, r
        else:
            cls.code, cls.data, cls.r = c.published(os.environ['NATIVE_REPO'])
        cls.result = c.analyse(cls.code, cls.data, cls.r, full_backoff=True)

    def test_selected_gate_layout_and_untouched_callee(self):
        r = self.result
        self.assertEqual(r['code_bytes'], SELECTED_SIZE)
        self.assertEqual(r['code_sha256'], sha256(self.code).hexdigest())
        self.assertEqual(r['data_sha256'], sha256(self.data).hexdigest())
        self.assertEqual(r['checked_gate_detours'], {hex(a):hex(b) for a,b in c.SELECTED_GATES.items()})
        self.assertEqual(r['rejected'], [])
        self.assertEqual(len(r['verified']), 1)
        self.assertFalse(r['physical'] or r['admission_attempted'] or r['irq_injected'])

    def test_selected_caller_does_not_run_displaced_stock_loads(self):
        rows = {r['mode']:r for r in self.result['verified'][0]['selected_cases']}
        self.assertEqual(set(rows), {'phase-miss','zero-count','address-miss','packet'})
        for key,x in rows.items():
            miss = key == 'phase-miss'
            self.assertEqual((x['return_pc'],x['result'],x['next_gate']),
                             (c.RESUME,int(miss),c.REPOLL if miss else c.POLL))
            self.assertEqual((x['countdown_stores'],x['first'],x['last']),
                             (10000,9999,0) if miss else (0,None,None))
            self.assertEqual(x['gate_cells_unchanged'], [0,0,0])
            self.assertEqual((x['indication_index'],x['generation']), (1535,7) if miss else (0,0))
            self.assertEqual(len(x['enqueue']), 2 if key=='packet' else 0)

    def test_modified_gate_target_is_rejected(self):
        damaged = bytearray(self.code)
        damaged[c.START_POLL-c.CODE+2] ^= 0x08
        with self.assertRaisesRegex(ValueError, 'Different checked gate'):
            c.references(damaged)


if __name__ == '__main__':
    unittest.main()
