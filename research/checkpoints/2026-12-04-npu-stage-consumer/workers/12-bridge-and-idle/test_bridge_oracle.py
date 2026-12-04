#!/usr/bin/env python3
"""Pure tests: python3 -B test_bridge_oracle.py (no coordinator or Unicorn needed)."""
from copy import deepcopy
from struct import pack
import unittest

from bridge_oracle import (ENTRY, FEATURE, FEATURE_CELL, FRAME, IDLE, LIVE, NATIVE_WORK,
                           POLL, SITE, TAIL, TICK_OFF, WORK_OFF, after_work_load, check_trace,
                           idle_stores, jump, metadata_addr, scheduler_words)


def fixture(feature=1, work=0, new=True, queued=True):
    sp, tick = 0x12340000, 0xfc
    words = (0x82503880, 1800, 0, 0, 0, 9, 984, 1, 0xcafebabe)
    args = [words] if queued else []
    ids = [7] if queued else []
    active = feature == 1
    native_owned = active and queued and not new
    tail = NATIVE_WORK if native_owned else TAIL
    x = list(range(32))
    x[1], x[2] = FEATURE, sp
    for i, value in LIVE.items():
        x[i] = value
    frame = bytearray(FRAME)
    frame[TICK_OFF] = tick
    frame[WORK_OFF:WORK_OFF+4] = pack('<I', work)
    start = (tuple(x), bytes(frame))
    if native_owned:
        # These genuinely differ in native code after publish/free; not cross-path invariants.
        for i in (1, 5, 8, 10, 18, 22, 25, 27, 31):
            x[i] ^= 0xbeef0000
        frame[:4] = pack('<I', words[-1])
    boundary = (tuple(x), bytes(frame))
    if work == 0:
        frame[TICK_OFF] = 6
        frame[WORK_OFF:WORK_OFF+4] = pack('<I', 10)
    bridged = active and new
    link = ENTRY + 12
    row = dict(start=start, tail=boundary, poll=(tuple(x), bytes(frame)),
               prefix=[FEATURE, 0x8400e518, 0x8400e51a, SITE if active else TAIL],
               feature_reads=[(FEATURE, FEATURE_CELL, 1, feature)], loaded=feature,
               stage_access=False, marks=(['site', 'bridge', 'consume'] if bridged else ['site']) if active else [],
               path=after_work_load(tail, work), work_reads=[(tail, sp+WORK_OFF, 4, work)],
               stores=idle_stores(work, tick), frame_writes=[(0, 4)] if native_owned else [],
               entry=[(start, (SITE, 4))] if bridged else [],
               consume=[(sp-16, link, start[0][1], link)] if bridged else [],
               c_returns=[(link, sp-16)] if bridged else [],
               calls=[[words, sp-32 if new else sp, link if new else 0x8400e6fe, 0]] if active and queued else [],
               frees=ids if active else [])
    return row, dict(feature=feature, work=work, tick=tick, new=new, args=args, ids=ids)


class Contract(unittest.TestCase):
    def test_link_decode_and_native_words(self):
        self.assertEqual(jump(SITE, bytes.fromhex('6f60245e')), ENTRY)
        self.assertEqual(jump(SITE, bytes.fromhex('eff0dfff'), 1), SITE - 4)
        with self.assertRaises(AssertionError):
            jump(SITE, bytes.fromhex('6f60245e'), 1)
        q = pack('<IHHB3s', 7, 0xf123, 0xfedc, 0x27, b'abc')
        self.assertEqual(metadata_addr(0x02500000, 7), 0x42503800)
        self.assertEqual(scheduler_words(0x02500000, q, 0xabcdef01),
                         (0x82503880, 0xf123, 0, 0, 0, 9, 0xfedc, 1, 0xabcdef01))

    def test_shapes_and_ticks(self):
        self.assertEqual(after_work_load(TAIL, 0x80000000), [TAIL, 0x8400e638, POLL])
        self.assertEqual(after_work_load(TAIL, 0)[:4], [TAIL, 0x8400e638, 0x8400e63c, IDLE])
        stores = idle_stores(0, 0xfc)
        self.assertEqual([e[3] for e in stores if e[1] == TICK_OFF], [253, 254, 255, 0, 1, 2, 3, 4, 5, 6])
        self.assertEqual([e[3] for e in stores if e[1] == WORK_OFF], list(range(11)))
        for new in (False, True):
            for case in ((0, 0, True), (2, 0x80000000, True), (1, 0, False),
                         (1, 0, True), (1, 0x80000000, True)):
                feat, work, queued = case
                with self.subTest(new=new, case=case):
                    trace, kw = fixture(feat, work, new, queued)
                    check_trace(trace, **kw)

    def test_skip_demands_an_actual_read(self):
        good, kw = fixture(2, 0x80000000)
        for changed in (dict(feature_reads=[]), dict(loaded=1), dict(stage_access=True),
                        dict(prefix=[FEATURE, 0x8400e518, 0x8400e51a, SITE])):
            with self.assertRaises(AssertionError):
                check_trace({**good, **changed}, **kw)

    def test_distinguishes_dead_scratch_and_live_frame(self):
        row, kw = fixture(new=False)
        check_trace(row, **kw)  # dead native registers plus outgoing arg slot changed
        x, f = row['tail']
        changed = bytearray(f)
        changed[WORK_OFF] = 1
        with self.assertRaises(AssertionError):
            check_trace({**row, 'tail': (x, bytes(changed))}, **kw)
        changed = list(x)
        changed[21] ^= 1  # s5 is the persistent feature pointer, not staging scratch
        with self.assertRaises(AssertionError):
            check_trace({**row, 'tail': (changed, f)}, **kw)

    def test_rejects_work_idle_and_abi_mutations(self):
        good, kw = fixture()
        for changed in (dict(stores=good['stores'][:-1]), dict(path=after_work_load(NATIVE_WORK, 0)),
                        dict(c_returns=[]), dict(frame_writes=[(0, 4)])):
            with self.assertRaises(AssertionError):
                check_trace({**good, **changed}, **kw)
        # Correct caller SP/frame isn't enough: the replacement must restore the original ra.
        x, f = good['tail']
        with self.assertRaises(AssertionError):
            check_trace({**good, 'tail': ((x[0], ENTRY, *x[2:]), f)}, **kw)
        for col, val in ((0, good['calls'][0][0][:-1] + (0,)), (1, good['calls'][0][1]-4), (3, None)):
            row = deepcopy(good)
            row['calls'][0][col] = val
            with self.assertRaises(AssertionError):
                check_trace(row, **kw)


if __name__ == '__main__':
    unittest.main()
