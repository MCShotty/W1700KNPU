"""Synthetic standard-library tests; no runner, binary, or hardware needed."""

from dataclasses import replace
from itertools import chain, islice
from struct import pack, pack_into, unpack_from
import unittest

import w26_reset as w


N, G = 16384, 32
P = w.Phase


def fixture(prior=w.Prior.WRAPPED, cursor=16383, **kwargs):
    return w.make_fixture(w.Ownership(initialized=True, pre_use=True, cpu_owned=True,
                                      healthy=True, outstanding=0),
                          prior=prior, cursor=cursor, **kwargs)


def rows(f, load, stores, clears, releases):
    """Scripted stimulus from the native listing, not expected_events()."""
    yield ('call', 0x840064B4, 0x3E901BA8, 0x84004E2C)
    yield ('call', 0x840064B4, 0x3E901B9C, 0x84004E38)
    if load:
        yield ('r', f.layout.gp + 0x7E0, 4, f.layout.table)
    addr = f.layout.table
    for value in range(stores):
        yield ('w', addr, 2, value)
        addr += 2
    if clears:
        yield ('w', 0x3E901BA4, 2, 0)
    if clears == 2:
        yield ('w', f.layout.gp + 0x7D8, 2, 0)
    if releases:
        yield ('call', 0x8400651C, 0x3E901BA8, 0x84004E66)
    if releases == 2:
        yield ('call', 0x8400651C, 0x3E901B9C, f.layout.caller_link)


def capture(f, pc, load, stores, clears, releases, returned=False):
    # Independently constructed synthetic snapshot, not predict().
    table = bytearray(f.before.table)
    g, gp = bytearray(f.before.global_cell), bytearray(f.before.gp_cells)
    for i in range(stores):
        pack_into('<H', table, G + 2 * i, i)
    if clears:
        pack_into('<H', g, 0, 0)
    if clears == 2:
        pack_into('<H', gp, 0, 0)
    return w.Observation(replace(f.before), rows(f, load, stores, clears, releases),
                         w.Image(bytes(table), f.before.regular, bytes(g), bytes(gp)),
                         pc, returned)


def full(f):
    return capture(f, f.layout.caller_link, True, N, 2, 2, True)


def edits(events, changes):
    for i, row in enumerate(events):
        yield changes.get(i, row)


def flip(data, index):
    out = bytearray(data)
    out[index] ^= 1
    return bytes(out)


class ResetTests(unittest.TestCase):
    def test_complete_prior_patterns(self):
        wrap = fixture()
        perm = fixture(w.Prior.PERMUTED, 0x139E)
        for f, head, last in ((wrap, (1, 2, 3), 0), (perm, (7, 12, 17), 2)):
            self.assertEqual(len(f.before.table), 2 * N + 2 * G)
            ids = unpack_from('<16384H', f.before.table, G)
            self.assertEqual((ids[:3], ids[-1]), (head, last))
            self.assertEqual(set(ids), set(range(N)))
            self.assertTrue(all(i != value for i, value in enumerate(ids)))
        self.assertEqual(wrap.before.global_cell[:2], b'\xff\x3f')
        self.assertEqual(len(wrap.before.regular), 2 * 0x7000 + 2 * G)

    def test_native_prefixes_and_full(self):
        # phase, slot selector, halt PC, load retired?, fills, clears, releases, events
        cases = (
            (P.BEFORE_TABLE_LOAD, None, 0x84004E3C, False, 0, 0, 0, 2),
            (P.BEFORE_FILL_STORE, 0, 0x84004E42, True, 0, 0, 0, 3),
            (P.BEFORE_FILL_STORE, 1, 0x84004E42, True, 1, 0, 0, 4),
            (P.BEFORE_FILL_STORE, 8192, 0x84004E42, True, 8192, 0, 0, 8195),
            (P.BEFORE_FILL_STORE, N-1, 0x84004E42, True, N-1, 0, 0, 0x4002),
            (P.BEFORE_GLOBAL_CLEAR, None, 0x84004E5A, True, N, 0, 0, 0x4003),
            (P.BEFORE_GP_CLEAR, None, 0x84004E5E, True, N, 1, 0, 0x4004),
            (P.BEFORE_RELEASE_A, None, 0x84004E62, True, N, 2, 0, 0x4005),
            (P.BEFORE_TAIL_B, None, 0x84004E72, True, N, 2, 1, 0x4006),
            (P.CALLER, None, 0x46510000, True, N, 2, 2, 0x4007),
        )
        for f in (fixture(), fixture(w.Prior.PERMUTED, 0x139E)):
            for phase, k, pc, read, n, c, r, count in cases:
                with self.subTest(prior=f.before.table[G], phase=phase, k=k):
                    cut = w.Cut(phase, k)
                    obs = capture(f, pc, read, n, c, r, phase is P.CALLER)
                    self.assertEqual(w.verify(f, cut, obs), count)
                    prediction = w.predict(f, cut)
                    self.assertEqual((prediction.after, prediction.halt_pc,
                                      prediction.returned, prediction.event_count),
                                     (obs.after, pc, phase is P.CALLER, count))

    def test_addresses_and_independently_specified_linked_pc(self):
        layout = w.Layout(gp=0x3E901000, table=0x46010002, regular=0x46030000,
                          caller_link=0x46050002)
        f = fixture(layout=layout)
        self.assertEqual(w.verify(f, w.Cut(P.CALLER), full(f)), 0x4007)
        # This address is synthetic, not a claim about a linked W26 build.
        pc, cut = 0x84059112, w.Cut(P.BEFORE_FILL_STORE, 29)
        obs = capture(f, pc, True, 29, 0, 0)
        with self.assertRaisesRegex(w.Mismatch, 'halt PC'):
            w.verify(f, cut, obs)
        self.assertEqual(w.verify(f, cut, replace(obs, events=map(list, obs.events)),
                                  linked_store_pc=pc), 32)
        for bad in (pc + 1, 0x84059800, 0x84004E42):
            with self.assertRaises(ValueError):
                w.predict(f, cut, linked_store_pc=bad)
        with self.assertRaises(ValueError):
            w.predict(f, w.Cut(P.BEFORE_GLOBAL_CLEAR), linked_store_pc=pc)

    def test_full_trace_is_ordered_not_a_final_state_comparison(self):
        f, cut = fixture(), w.Cut(P.CALLER)
        table, t = f.layout.table, 3 + N
        changes = (
            {0: ('call', 0x840064B4, 0x3E901B9C, 0x84004E2C),
             1: ('call', 0x840064B4, 0x3E901BA8, 0x84004E38)},
            {1: ('call', 0x840064B4, 0x3E901B9C, 0x84004E3C)},
            {2: ('r', f.layout.gp + 0x7DC, 4, f.layout.regular)},
            {2: ('r', f.layout.gp + 0x7E0, 2, table)},
            {2: ('r', f.layout.gp + 0x7E0, 4, f.layout.regular)},
            {3: ('w', table, 4, 0)},
            {3: ('w', table + 2, 2, 1), 4: ('w', table, 2, 0)},
            {4: ('w', table, 2, 0)},
            {4: ('w', table + 2, 2, 0x10001)},
            {4: ('w', table + 2, 2, True)},
            {4: ('w', table + 2, 2.0, 1)},
            {4: ('w', table + 2, 2)},
            {t-1: ('w', table + 2*N, 2, N-1)},
            {t: ('w', f.layout.gp + 0x7D8, 2, 0), t+1: ('w', 0x3E901BA4, 2, 0)},
            {t: ('w', 0x3E901BA4, 4, 0)},
            {t+2: ('call', 0x8400651C, 0x3E901B9C, 0x84004E66),
             t+3: ('call', 0x8400651C, 0x3E901BA8, f.layout.caller_link)},
            {t+3: ('call', 0x8400651C, 0x3E901B9C, 0x84004E76)},
        )
        for change in changes:
            with self.subTest(change=change):
                obs = full(f)
                with self.assertRaisesRegex(w.Mismatch, f'event {min(change)}:'):
                    w.verify(f, cut, replace(obs, events=edits(obs.events, change)))

    def test_full_snapshots_include_guards_cursors_and_regular_bytes(self):
        f, cut = fixture(), w.Cut(P.CALLER)
        for field, index in (('table', 0), ('table', -1), ('table', G+2*N-1),
                             ('regular', 0), ('regular', -1), ('regular', G+2*0x7000-1),
                             ('global_cell', 0), ('global_cell', 2),
                             ('gp_cells', 0), ('gp_cells', 2),
                             ('gp_cells', 4), ('gp_cells', 8)):
            with self.subTest(field=field, index=index):
                obs = full(f)
                bad = replace(obs.after, **{field: flip(getattr(obs.after, field), index)})
                with self.assertRaisesRegex(w.Mismatch, rf'after\.{field}'):
                    w.verify(f, cut, replace(obs, after=bad))
        obs = full(f)
        other = fixture(w.Prior.PERMUTED).before
        with self.assertRaisesRegex(w.Mismatch, r'before\.table'):
            w.verify(f, cut, replace(obs, before=other))

    def test_prefix_must_exclude_the_pending_effect(self):
        f = fixture()
        for cut, pc, effects, premature in (
            (w.Cut(P.BEFORE_TABLE_LOAD), 0x84004E3C, (False, 0, 0, 0), (True, 0, 0, 0)),
            (w.Cut(P.BEFORE_FILL_STORE, 13), 0x84004E42, (True, 13, 0, 0), (True, 14, 0, 0)),
            (w.Cut(P.BEFORE_GLOBAL_CLEAR), 0x84004E5A, (True, N, 0, 0), (True, N, 1, 0)),
            (w.Cut(P.BEFORE_GP_CLEAR), 0x84004E5E, (True, N, 1, 0), (True, N, 2, 0)),
            (w.Cut(P.BEFORE_RELEASE_A), 0x84004E62, (True, N, 2, 0), (True, N, 2, 1)),
            (w.Cut(P.BEFORE_TAIL_B), 0x84004E72, (True, N, 2, 1), (True, N, 2, 2)),
        ):
            with self.subTest(cut=cut):
                obs = capture(f, pc, *effects)
                with self.assertRaisesRegex(w.Mismatch, 'extra event'):
                    w.verify(f, cut, replace(obs, events=rows(f, *premature)))
                if effects[1:3] != premature[1:3]:
                    early = capture(f, pc, *premature).after
                    with self.assertRaisesRegex(w.Mismatch, 'after'):
                        w.verify(f, cut, replace(obs, after=early))
                with self.assertRaisesRegex(w.Mismatch, 'caller-arrival'):
                    w.verify(f, cut, replace(obs, returned=True))
        with self.assertRaisesRegex(w.Mismatch, 'caller-arrival'):
            w.verify(f, w.Cut(P.CALLER), replace(full(f), returned=False))

    def test_one_pass_and_bounded_extra_probe(self):
        f, cut = fixture(cursor=0), w.Cut(P.CALLER)
        obs = full(f)

        class OnePass:
            used = False

            def __iter__(self):
                if self.used:
                    raise AssertionError('stream reopened')
                self.used = True
                return obs.events

            def __len__(self):
                raise AssertionError('no eager length or materialization')

        self.assertEqual(w.verify(f, cut, replace(obs, events=OnePass())), 0x4007)
        with self.assertRaisesRegex(w.Mismatch, 'ended early'):
            w.verify(f, cut, replace(obs, events=islice(full(f).events, 0x4006)))
        # Filter one real same-value GP cursor clear; unchanged bytes do not excuse it.
        missing = (row for i, row in enumerate(full(f).events) if i != N + 4)
        with self.assertRaisesRegex(w.Mismatch, f'event {N+4}:'):
            w.verify(f, cut, replace(obs, events=missing))

        def surplus():
            yield ('w', f.layout.regular, 2, 0)
            self.fail('read past the single extra-event probe')

        with self.assertRaisesRegex(w.Mismatch, 'extra event'):
            w.verify(f, cut, replace(obs, events=chain(full(f).events, surplus())))

    def test_cursor_seeds_are_independent(self):
        base = fixture(w.Prior.PERMUTED, cursor=71)
        before = replace(base.before, gp_cells=pack('<H', 94) + base.before.gp_cells[2:])
        f = replace(base, before=before)
        for phase, pc, clears, cursors in (
            (P.BEFORE_GLOBAL_CLEAR, 0x84004E5A, 0, (71, 94)),
            (P.BEFORE_GP_CLEAR, 0x84004E5E, 1, (0, 94)),
            (P.BEFORE_RELEASE_A, 0x84004E62, 2, (0, 0)),
        ):
            with self.subTest(phase=phase):
                obs = capture(f, pc, True, N, clears, 0)
                seen = tuple(unpack_from('<H', b)[0] for b in (obs.after.global_cell, obs.after.gp_cells))
                self.assertEqual(seen, cursors)
                self.assertEqual(w.verify(f, w.Cut(phase), obs), N + 3 + clears)

    def test_invalid_fixture_and_checkpoint_inputs(self):
        f = fixture()
        with self.assertRaises(TypeError):
            w.make_fixture(prior=w.Prior.WRAPPED)
        for field, value in (('initialized', False), ('pre_use', False),
                             ('cpu_owned', False), ('healthy', False),
                             ('outstanding', 1), ('outstanding', False)):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                replace(f.ownership, **{field: value})
        with self.assertRaises(ValueError):
            replace(f, ownership=None)
        for address in (f.layout.table, f.layout.table + 2*N + 2*G - 2, 0xFFFFFFFE):
            with self.subTest(address=address), self.assertRaises(ValueError):
                replace(f.layout, regular=address)
        with self.assertRaises(ValueError):
            replace(f.layout, caller_link=0x84004E4E)
        with self.assertRaises(ValueError):
            replace(f.before, table=f.before.table[:-2])
        for name, data in (
            ('table', f.before.table[:G] + pack('<H', 2) + f.before.table[G+2:]),
            ('table', f.before.table[:G] + pack('<H', N) + f.before.table[G+2:]),
            ('gp_cells', pack('<H', N) + f.before.gp_cells[2:]),
            ('global_cell', pack('<H', N) + f.before.global_cell[2:]),
            ('gp_cells', flip(f.before.gp_cells, 8)),
        ):
            with self.subTest(field=name), self.assertRaises(ValueError):
                replace(f, before=replace(f.before, **{name: data}))
        for phase, k in ((P.BEFORE_FILL_STORE, N), (P.BEFORE_FILL_STORE, -1),
                         (P.BEFORE_FILL_STORE, False), (P.BEFORE_FILL_STORE, None),
                         (P.BEFORE_GP_CLEAR, 0), ('caller', None)):
            with self.subTest(phase=phase, k=k), self.assertRaises(ValueError):
                w.Cut(phase, k)

    def test_predictions_remain_a_separate_api(self):
        f, cut = fixture(), w.Cut(P.BEFORE_FILL_STORE, 2)
        self.assertEqual(tuple(w.expected_events(f, cut)), tuple(rows(f, True, 2, 0, 0)))
        with self.assertRaisesRegex(ValueError, 'Observation'):
            w.verify(f, cut, w.predict(f, cut))


if __name__ == '__main__':
    unittest.main()
