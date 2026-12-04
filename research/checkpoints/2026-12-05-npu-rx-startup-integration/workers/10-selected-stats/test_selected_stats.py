"""Synthetic projection tests only. No image, emulation or measured pointer."""
from dataclasses import replace
from itertools import chain, repeat
import unittest

import selected_stats as v


# Fictional linkage, observations, allocator returns and image/run identities.
L = v.Links(0x84060000, 0x84060200, 0x84060400, 0x84061000, 0x84061048, 0x84061200,
            (0x8406026c,), (0x8406045c,), (0x84061220,))
P = v.Plan(v.Origin('offline-fixture-A', 'reset-before', 0, '1' * 64, '2' * 64, '3' * 64, True),
           L, 2, v.Call(0x84053000, 0x84053004),
           v.Leaf((0x8400b938,), v.Call(0x8400b92e, 0x8400b932)),
           v.Leaf((0x8400bac4,), v.Call(0x8400bab4, 0x8400bab8)))
Q = replace(P, origin=replace(P.origin, run='reset-after', code='4' * 64),
            caller=v.Call(0x84053110, 0x84053114))
SP, PTR = 0x84120000, 0x20002000


class Tape:
    def __init__(self, plan):
        self.plan, self.rows, self.named = plan, [], {}

    def add(self, event, *, gap=7, name=None):
        step = self.rows[-1].step + gap if self.rows else 0
        if name is not None:
            self.named[name] = len(self.rows)
        self.rows.append(v.Record(self.plan.origin, len(self.rows), step, event))

    def edge(self, src, dst, sp, ra, a0=0, *, gap=7, name=None, **regs):
        self.add(v.Edge(src, v.Regs(dst, sp, ra, a0, **regs)), gap=gap, name=name)

    def sw(self, pc, addr, value, *, gap=7, name=None):
        self.add(v.Store(pc, addr, 4, value), gap=gap, name=name)

    def change_after(self, name, **regs):
        i = self.named[name]
        r = self.rows[i]
        self.rows[i] = replace(r, event=replace(r.event, after=replace(r.event.after, **regs)))

    def without(self, *names):
        omit = {self.named[name] for name in names}
        return [replace(r, seq=i) for i, r in enumerate(r for r in self.rows if r.seq not in omit)]


def getter(t, site, sp, tag, result, *, name, via='startup', gap=7):
    link = site.link
    t.edge(site.pc, 0x84005200, sp, link, tag, gap=gap, name=name + '.call')
    t.edge(0x84005200, L.dispatch, sp, link, tag, gap=1, name=name + '.entry')
    if via == 'startup':
        n = {0x8400b932: 23, 0x8400a376: 26, 0x8400bab8: 29}[link]
        t.edge(0x84060084, L.startup, sp, link, tag, a1=link, gap=n, name=name + '.tail')
        epc = 0x8406026c
    elif via == 'callback':
        t.edge(0x8406008c, L.callback, sp, link, tag, a1=link,
               gap=5 if link == 0x8400a3ae else 8, name=name + '.tail')
        epc = 0x8406045c
    else:
        t.edge(0x8406007c, 0x84005204, sp, link, tag, a4=0x80, gap=32, name=name + '.tail')
        t.edge(0x84005204, 0x84005208, sp, link, tag, gap=1)
        t.edge(0x84005210, 0x8400522c, sp, link, tag, gap=3)
        t.edge(0x84005230, 0x84005234, sp, link, tag, gap=2)
        epc = 0x84005282 if result else 0x8400526c
    t.edge(epc, link, sp, link, result, gap=(10 if result else 9) if via == 'table' else 70,
           name=name + '.return')


def stats(t, caller, sp, ptr, *, valid=1, swap=False, gap=7):
    mode = t.plan.mode
    load, pc, ret, tag, slot, words = (
        (0x8400a3a8, 0x8400a3aa, 0x8400a3ae, 10, 0x3e901f04, 250),
        (0x8400a394, 0x8400a396, 0x8400a39a, 9, 0x3e901f18, 250),
        (0x8400a370, 0x8400a372, 0x8400a376, 11, 0x3e901f08, 28),
    )[mode]
    f, resume = sp - 16, caller.link
    t.edge(caller.pc, 0x8400a364, sp, resume, mode, gap=gap)
    t.sw(0x8400a366, f + 12, resume, gap=2)
    t.edge(0x8400a368, load if mode == 0 else 0x8400a36a, f, resume, mode, gap=1)
    if mode:
        t.edge(0x8400a36c, load, f, resume, mode, a5=1, gap=2)
    getter(t, v.Call(pc, ret), f, tag, ptr, name='stats', gap=2,
           via='startup' if mode == 2 else 'callback')
    if mode == 2:
        slot_pc = 0x8400a37a
        t.edge(ret, slot_pc, f, ret, ptr, a5=0x3e902376, gap=1, name='stats.resume')
    else:
        shim, check_tag, a5, slot_pc = (
            (L.stats0, 10, 0x3e9023ae, 0x8400a3b2),
            (L.stats2, 9, 0x3e90239a, 0x8400a39e),
        )[mode ^ int(swap)]
        inner = f - 16
        t.edge(ret, shim, f, ret, ptr, gap=1, name='stats.resume')
        t.sw(shim + 4, inner + 12, ret, gap=2)
        t.sw(shim + 8, inner + 8, ptr, gap=1)
        t.edge(shim + 0x14, L.valid, inner, shim + 0x18, ptr, a1=check_tag, gap=3)
        t.edge(0x84061220, shim + 0x18, inner, shim + 0x18, valid, gap=40)
        t.edge(shim + 0x28, shim + (0x2c if valid else 0x38), f, ret, ptr, gap=5)
        if not valid:
            t.edge(shim + 0x44, resume, sp, resume, 0, gap=4)
            return
        t.edge(shim + 0x34, slot_pc, f, ret, ptr, a5=a5, gap=3)
    t.sw(slot_pc, slot, ptr, gap=1)
    for i in range(words):
        t.sw(0x8400a384, ptr + 4 * i, 0, gap=3 if i else (4 if mode == 2 else 5),
             name='clear.' + str(i))
    t.edge(0x8400a392, resume, sp, resume, ptr + 4 * words, gap=5)


def cold(plan=P, *, ptr=PTR, table=0x20004000):
    t = Tape(plan)
    t.add(v.Regs(0x8400420a, 0, 0, 0))
    f = SP - 16
    t.edge(plan.caller.pc, 0x8400d1d4, SP, plan.caller.link, gap=800000)
    t.sw(0x8400d202, f + 12, plan.caller.link, gap=14)
    t.edge(0x8400d28e, 0x8400b928, f, 0x8400d292, gap=356)
    getter(t, plan.base.getter, f - 16, 1, 0x20001000, name='base', gap=4)
    t.edge(0x8400b938, 0x8400d292, f, 0x8400d292, 0x20001000)
    stats(t, v.Call(0x8400d294, 0x8400d298), f, ptr, gap=2)
    t.sw(0x8400d29c, 0x3e904588, 0, gap=2)
    t.sw(0x8400d2a6, 0x3e9021e0, 0x1a, gap=3)
    t.sw(0x8400d2ae, 0x3e9021e4, 0, gap=2)
    t.sw(0x8400d2b6, 0x3e902a84, 0, gap=2)
    t.edge(0x8400d2ba, 0x8400baae, f, 0x8400d2be, gap=1)
    getter(t, plan.stride.getter, f - 16, 2, 0x20003000, name='stride', gap=4)
    t.edge(0x8400bac4, 0x8400d2be, f, 0x8400d2be, 0x20003000)
    getter(t, v.Call(0x8400d2c2, 0x8400d2c6), f, 0x109, table, name='rom', via='table', gap=2)
    t.sw(0x8400d2cc, 0x3e902ac0, table, gap=3)
    t.edge(0x8400d2d2, plan.caller.link, SP, plan.caller.link, table, gap=2)
    t.edge(0x8400e37a, 0x84047000, SP, 0x8400e37e)
    t.add(v.Stop(0x84047000, 'gate-entry'), gap=1, name='stop')
    return t


def control(mode, **kw):
    plan = replace(P, mode=mode, base=None, stride=None,
                   origin=replace(P.origin, run=f'lane-{mode}-fixture'))
    t = Tape(plan)
    stats(t, plan.caller, SP, PTR, **kw)
    t.add(v.Stop(plan.caller.link, 'caller-resume'), gap=1)
    return t


class SelectedStatisticsTest(unittest.TestCase):
    def check(self, t):
        return v.validate(iter(t.rows), plan=t.plan)

    def compare(self, a, b):
        return v.compare_reset(iter(a.rows), iter(b.rows), parent_plan=a.plan, child_plan=b.plan)

    def test_cold_selected_pair_and_native_table_miss(self):
        for table in (0, 0x20004000):
            with self.subTest(table_hit=bool(table)):
                a, b = self.compare(cold(table=table), cold(Q, table=table))
                self.assertTrue(a.origin.fixture and b.origin.fixture)
                self.assertEqual(a.statistics, v.Statistics(2, None, None, 0x3e901f08, 28, PTR + 112))
                self.assertEqual([(g.tag, g.call.link, g.binding) for g in a.getters], [
                    (1, 0x8400b932, v.STARTUP), (11, 0x8400a376, v.STARTUP),
                    (2, 0x8400bab8, v.STARTUP), (0x109, 0x8400d2c6, v.NATIVE)])
                self.assertEqual(a.stores[-1], v.Store(0x8400d2cc, 0x3e902ac0, 4, table))
                self.assertEqual(a.wrapper_a0, table)

    def test_callback_lanes_and_unwind(self):
        for mode, hook, slot in ((0, 'stats0', 0x3e901f04), (1, 'stats2', 0x3e901f18)):
            with self.subTest(mode=mode):
                success, denied = self.check(control(mode)), self.check(control(mode, valid=0))
                self.assertEqual(success.getters[0].binding, v.CALLBACK)
                self.assertEqual(success.statistics, v.Statistics(
                    mode, 'npu_emulation_rx_' + hook, 1, slot, 250, PTR + 1000))
                self.assertEqual(denied.statistics, v.Statistics(mode, 'npu_emulation_rx_' + hook, 0, None, 0, 0))
                self.assertEqual(denied.getters[0].a0, PTR)  # the result is not the guard's return
                self.assertFalse(denied.stores)

    def test_redirect_around_selected_getter_even_with_same_helper_and_effects(self):
        t = cold()
        t.change_after('stats.call', pc=L.startup, a1=0x8400a376)
        with self.assertRaisesRegex(v.EvidenceError, 'destination PC.*84005200'):
            v.validate(t.without('stats.entry', 'stats.tail'), plan=t.plan)
        t = cold()
        t.change_after('stats.entry', pc=0x84005204, a4=0x80)
        with self.assertRaisesRegex(v.EvidenceError, 'destination PC.*84060000'):
            self.check(t)

    def test_argument_and_return_are_not_inferred_from_layout(self):
        t = cold()
        t.change_after('stats.tail', a1=11)
        with self.assertRaisesRegex(v.EvidenceError, 'a1 mismatch'):
            self.check(t)
        t = cold()
        t.change_after('stats.return', a0=0)
        t.change_after('stats.resume', a0=0)
        with self.assertRaisesRegex(v.EvidenceError, 'unsupported native clear range'):
            self.check(t)
        t = cold()
        t.change_after('stats.return', pc=0x8400a37a)
        with self.assertRaisesRegex(v.EvidenceError, 'destination PC.*8400a376'):
            self.check(t)

    def test_swapped_lane_even_when_both_would_unwind_to_same_status(self):
        self.assertEqual(self.check(control(1, valid=0)).statistics.a0, 0)
        with self.assertRaisesRegex(v.EvidenceError, 'destination PC.*84061048'):
            self.check(control(1, valid=0, swap=True))
        t = cold()
        t.change_after('stats.resume', pc=L.stats2)
        with self.assertRaisesRegex(v.EvidenceError, 'destination PC.*8400a37a'):
            self.check(t)

    def test_cross_machine_splice_and_cross_machine_pair(self):
        t = cold()
        foreign_plan = replace(P, origin=replace(P.origin, machine='offline-fixture-B'))
        foreign = cold(foreign_plan)
        i = t.named['stats.return']
        self.assertEqual(foreign.rows[i].event, t.rows[i].event)
        t.rows[i] = foreign.rows[i]  # identical ordinal, registers and PC, wrong producer
        with self.assertRaisesRegex(v.EvidenceError, 'foreign machine/run'):
            self.check(t)
        foreign_child = cold(replace(Q, origin=replace(Q.origin, machine='offline-fixture-B')))
        self.check(foreign_child)  # internally coherent; still not the paired machine
        with self.assertRaisesRegex(v.EvidenceError, 'unmatched replay/machine'):
            self.compare(cold(), foreign_child)
        c = cold(Q)
        c.rows = cold(P).rows  # do not reuse a matching parent's rows for the child
        with self.assertRaisesRegex(v.EvidenceError, 'foreign machine/run'):
            self.compare(cold(), c)

    def test_incomplete_wrong_order_and_overlong_projection(self):
        t = cold()
        for n in (1, t.named['stats.return'], len(t.rows) - 1):
            with self.subTest(prefix=n), self.assertRaisesRegex(v.EvidenceError, 'incomplete projection'):
                v.validate(t.rows[:n], plan=P)
        with self.assertRaisesRegex(v.EvidenceError, 'instruction gap mismatch'):
            v.validate(t.without('clear.10'), plan=P)
        i = t.named['stop']
        with self.assertRaisesRegex(v.EvidenceError, 'wrong capture termination'):
            v.validate(t.rows[:i] + [replace(t.rows[i], event=v.Stop(0x84047000, 'budget'))], plan=P)
        with self.assertRaisesRegex(v.EvidenceError, 'projection ordinal gap or reorder'):
            v.validate(t.rows[:2] + [replace(t.rows[2], seq=0)] + t.rows[3:], plan=P)
        with self.assertRaisesRegex(v.EvidenceError, 'trailing projection'):
            v.validate(chain(t.rows, repeat(t.rows[-1])), plan=P)

    def test_parent_child_compares_observed_a0_not_just_counts_or_tags(self):
        a, b = cold(), cold(Q, ptr=PTR + 0x1000)
        self.assertEqual(self.check(a).statistics.words, self.check(b).statistics.words)
        with self.assertRaisesRegex(v.EvidenceError, 'getter path/arguments/returns differ'):
            self.compare(a, b)
        b = cold(Q)
        b.rows.pop()
        with self.assertRaisesRegex(v.EvidenceError, 'incomplete projection'):
            self.compare(a, b)


if __name__ == '__main__':
    unittest.main()
