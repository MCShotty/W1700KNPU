import importlib.util
import os
from struct import pack
import unittest

from primary_rv32 import FRAME, RET, STOP, run_guest, verify_case, verify_reoffer
from primary_rv32_cases import (
    ACCEPT, Call, Case, DONE, EMPTY_ID, HEAD, HarnessError, NULL_LEN, REFUSE,
    REOFFER_FOLLOWUPS, Reply, STATS, U32, VISIT, after_return, expected,
    make_fixture, normal_cases, read_sram, reoffer_case, slot_at,
)
from primary_rv32_images import (
    BODY_ENTRY, DEFER_SITE, DEFER_TAIL, FREE, NATIVE_DROP1, NATIVE_ENTRY,
    NATIVE_EPILOGUE, NATIVE_JALS, NATIVE_REFUSE, NATIVE_RET, PUBLISH,
    TAIL_BYTES, TAIL_JUMP, Text, _Image, _published_pins, digest, jal_at,
    load_native, load_primary, native_from_pair,
)

CASES = {case.name: case for case in normal_cases()}


def oracle(name):
    fixture = make_fixture(CASES[name])
    return fixture, expected(fixture)


def at_head(trace, lane, i):
    return read_sram(trace.ram, slot_at(lane, i), 12)


def edges(trace, label):
    return [e for e in trace.edges if e.label == label]


class OwnershipChecks:
    def assert_reoffer(self, records):
        (seed, first), (retry_input, retry), (idle_input, idle) = records
        self.assertEqual(retry_input.ram, first.ram)
        self.assertEqual(idle_input.ram, retry.ram)
        self.assertEqual([t.outcome for _, t in records], ['returned'] * 3)
        self.assertEqual(read_sram(first.ram, HEAD[0], 2), 0)
        self.assertEqual(at_head(first, 0, 511), U32)
        self.assertEqual(at_head(first, 0, 0), read_sram(seed.ram, slot_at(0, 0), 12))
        self.assertEqual([(c.service, c.returned, c.result) for c in first.calls],
                         [('publish', True, 0), ('free', True, None), ('publish', True, 1)])
        self.assertEqual(first.calls[1].args, (0x8003,))
        self.assertEqual(first.events[-2:], (('return', 'publish', 1), ('exit',)))
        self.assertEqual(read_sram(retry.ram, HEAD[0], 2), 1)
        self.assertEqual(at_head(retry, 0, 0), U32)
        self.assertEqual(at_head(retry, 0, 511), U32)
        self.assertEqual(retry.calls, (Call('publish', first.calls[-1].args, True, 0),
                                       Call('free', (4,), True)))
        self.assertEqual(idle.calls, ())
        self.assertEqual(idle.ram, retry.ram)
        self.assertFalse(any(e[0] == 'w' for e in idle.events))
        for t, (visits, retired) in ((first, (2, 1)), (retry, (3, 2)), (idle, (3, 2))):
            for offset, delta in ((VISIT, visits), (DONE, retired), (ACCEPT, retired), (REFUSE, 0)):
                addr = STATS[0] + offset
                self.assertEqual(read_sram(t.ram, addr, 4), (read_sram(seed.ram, addr, 4) + delta) & U32)


class FixtureTests(unittest.TestCase, OwnershipChecks):
    def test_unowned_does_not_read_stale_id_or_write(self):
        for lane, head, root, ring, flags_addr in (
            (0, (0x3E902CEC, 37), 0x3E902AA8, 0x42000000, 0x420001C6),
            (1, (0x3E902AAC, 233), 0x3E901F48, 0x42002000, 0x42002AF6),
        ):
            f, trace = oracle(f'lane{lane}-empty')
            self.assertEqual(trace.events, (('r', head[0], 2, head[1]), ('r', root, 4, ring),
                                            ('r', flags_addr, 1, 0xB6), ('exit',)))
            self.assertEqual(trace.ram, f.ram)
            self.assertEqual(trace.calls, ())

    def test_accepted_literal_trace(self):
        _, trace = oracle('lane0-accepted')
        self.assertEqual(trace.events, (
            ('r', 0x3E902CEC, 2, 37), ('r', 0x3E902AA8, 4, 0x42000000),
            ('r', 0x420001C6, 1, 0xAD), ('r', 0x3E901F04, 4, 0x42004100),
            ('r', 0x420001BC, 4, 0x18003), ('r', 0x42004124, 4, U32),
            ('w', 0x42004124, 4, 0), ('r', 0x420001C2, 2, 0x8123),
            ('r', 0x3E90396C, 4, 0xBFFFF800), ('r', 0x420001C6, 1, 0xAD),
            ('r', 0x8C001000, 4, 0xDEED1001), ('r', 0x420001C4, 2, 0x8ACE),
            ('r', 0x420001C7, 1, 0xE7), ('r', 0x420001C0, 2, 0xF123),
            ('enter', 'publish', 0x8C001080, 0x8123, 0, 0xF123, 0xE7, 43, 0x8ACE, 0, 0xDEED1001),
            ('return', 'publish', 0), ('r', 0x3E901F04, 4, 0x42004100),
            ('r', 0x42004130, 4, 0x6A000030), ('r', 0x420001BC, 2, 0x8003),
            ('w', 0x42004130, 4, 0x6A000031), ('enter', 'free', 0x8003), ('return', 'free'),
            ('w', 0x420001BC, 4, U32), ('w', 0x420001C0, 4, 0),
            ('w', 0x420001C4, 2, 0), ('w', 0x420001C7, 1, 0), ('w', 0x420001C6, 1, 0),
            ('r', 0x3E901F04, 4, 0x42004100), ('w', 0x3E902CEC, 2, 38),
            ('r', 0x42004114, 4, 0x6A000014), ('w', 0x42004114, 4, 0x6A000015),
            ('r', 0x3E902AA8, 4, 0x42000000), ('r', 0x420001D2, 1, 0xB6), ('exit',),
        ))

    def test_lane_specific_refusals(self):
        for lane, result in ((0, U32), (1, 7)):
            with self.subTest(lane=lane):
                f, t = oracle(f'lane{lane}-refused')
                head = f.case.heads[lane]
                offer = Call('publish', (0x90001880, 0xF00D, lane, 0x8120, 0xB8,
                                         53, 0xF234, 1, 0xFEED2002), True, result)
                self.assertEqual(t.outcome, 'returned')
                if lane == 0:
                    self.assertEqual(t.calls, (offer,))
                    self.assertEqual(t.events[-2:], (('return', 'publish', U32), ('exit',)))
                    self.assertEqual([e for e in t.events if e[0] == 'w'], [('w', 0x42004124, 4, 0)])
                    self.assertEqual(at_head(t, 0, head), read_sram(f.ram, slot_at(0, head), 12))
                    self.assertEqual(read_sram(t.ram, HEAD[0], 2), head)
                else:
                    self.assertEqual(t.calls, (offer, Call('free', (4,), True)))
                    self.assertEqual(at_head(t, 1, head), U32)
                    self.assertEqual(read_sram(t.ram, HEAD[1], 2), head + 1)
                for off, delta in ((REFUSE, lane), (DONE, lane), (ACCEPT, 0), (VISIT, 1)):
                    a = STATS[lane] + off
                    self.assertEqual(read_sram(t.ram, a, 4), (read_sram(f.ram, a, 4) + delta) & U32)

    def test_null_length_vs_signed_empty(self):
        for lane in (0, 1):
            for name, offset, length_sample in (
                ('null-length', NULL_LEN, True), ('signed-empty', EMPTY_ID, False),
            ):
                f, t = oracle(f'lane{lane}-{name}')
                s = slot_at(lane, f.case.heads[lane])
                self.assertEqual([e for e in t.events if e[:2] == ('r', s + 6)],
                                 [('r', s + 6, 2, 0)] if length_sample else [])
                self.assertEqual(t.calls, ())
                self.assertEqual(t.outcome, 'returned')
                self.assertEqual(read_sram(t.ram, s, 12), U32)
                a = STATS[lane] + offset
                self.assertEqual(read_sram(t.ram, a, 4), read_sram(f.ram, a, 4) + 1)

    def test_pending_stops_before_retire_or_index_update(self):
        for lane in (0, 1):
            for service in ('publish', 'free'):
                f, t = oracle(f'lane{lane}-{service}-pending')
                head = f.case.heads[lane]
                s = slot_at(lane, head)
                b = STATS[lane]
                self.assertEqual(t.outcome, f'pending-{service}')
                self.assertEqual(t.events[-1], ('pending', service))
                self.assertEqual([(c.service, c.returned) for c in t.calls],
                                 [('publish', False)] if service == 'publish' else
                                 [('publish', True), ('free', False)])
                self.assertEqual(read_sram(t.ram, s, 12), read_sram(f.ram, s, 12))
                self.assertEqual(read_sram(t.ram, HEAD[lane], 2), head)
                self.assertEqual(read_sram(t.ram, b + DONE, 4), read_sram(f.ram, b + DONE, 4))
                self.assertEqual(read_sram(t.ram, b + VISIT, 4),
                                 (read_sram(f.ram, b + VISIT, 4) + 1) & U32)
                for off in (ACCEPT, REFUSE):
                    delta = int(service == 'free' and off == (ACCEPT if lane == 0 else REFUSE))
                    self.assertEqual(read_sram(t.ram, b + off, 4),
                                     (read_sram(f.ram, b + off, 4) + delta) & U32)
                with self.assertRaisesRegex(HarnessError, 'unreturned'):
                    after_return(f, t, 'illegal retry', ())

    def test_wrap_and_lane_budgets(self):
        _, t = oracle('lane0-wrap')
        self.assertEqual([e[3] for e in t.events if e[:3] == ('w', HEAD[0], 2)], [0, 1])
        self.assertEqual([c.result for c in t.calls if c.service == 'publish'], [0, 0])
        f, t = oracle('lane1-wrap')
        s = slot_at(1, 0)
        self.assertEqual(read_sram(t.ram, HEAD[1], 2), 0)
        self.assertEqual(read_sram(t.ram, s, 12), read_sram(f.ram, s, 12))
        self.assertNotIn(('r', s + 10, 1, 0xD7), t.events)
        f, t = oracle('lane0-budget')
        s = slot_at(0, 144)
        self.assertEqual(read_sram(t.ram, HEAD[0], 2), 144)
        self.assertEqual(read_sram(t.ram, STATS[0] + VISIT, 4), 255)
        self.assertEqual(sum(e[:3] == ('w', HEAD[0], 2) for e in t.events), 256)
        self.assertNotIn(('r', s + 10, 1, 0xCF), t.events)
        self.assertEqual(read_sram(t.ram, s, 12), read_sram(f.ram, s, 12))

    def test_reoffer_golden(self):
        f = make_fixture(reoffer_case())
        t = expected(f)
        records = [(f, t)]
        for name, replies in REOFFER_FOLLOWUPS:
            f = after_return(f, t, name, replies)
            t = expected(f)
            records.append((f, t))
        self.assert_reoffer(records)

    def test_invalid_inputs_fail_closed(self):
        with self.assertRaisesRegex(HarnessError, 'CODE SHA-256'):
            native_from_pair(b'not a pinned image', b'not a runtime view')
        with self.assertRaisesRegex(HarnessError, '512 slots'):
            make_fixture(Case('bad head', 0, (512, 0)))
        with self.assertRaisesRegex(HarnessError, 'pending call must be the final reply'):
            make_fixture(Case('bad tape', 0, replies=(Reply('publish', None), Reply('free'))))


class ImageTests(unittest.TestCase):
    def test_selected_tail_jumps(self):
        self.assertEqual(jal_at(TAIL_JUMP, TAIL_BYTES[4:8]), (0, NATIVE_EPILOGUE))
        self.assertEqual(jal_at(DEFER_TAIL + 12, TAIL_BYTES[12:]), (0, DEFER_SITE + 4))

    def test_receipt_checks_runtime_not_raw_and_rejects_cross_pairs(self):
        # Test only the receipt field binding; no synthetic pair is passed to admission.
        p0, p1 = (b'selected code', b'selected live'), (b'primary code', b'primary live')
        proof = dict(loader=dict(rows={n: dict(copied=digest(code), runtime_data=digest(live))
                                       for n, (code, live) in zip(('parent', 'candidate'), (p0, p1))}),
                     build=dict(data=digest(b'primary raw')))
        _published_pins(proof, (p0, p1))
        for wrong in ((p0[0], p1[1]), (p1[0], p0[1]), (p1[0], b'primary raw')):
            with self.assertRaisesRegex(HarnessError, 'not bound'):
                _published_pins(proof, (p0, wrong))


# Tiny runner-only probes, not candidate images or substitutes for loader fixtures.
PROBE_ENTRY = 0x84100000


def jal(pc, dest):
    x = (dest - pc) & 0x1FFFFF
    return 0xEF | ((x & 0x100000) << 11) | ((x & 0x7FE) << 20) | ((x & 0x800) << 9) | (x & 0xFF000)


def probe(blob, kind='probe', pc=PROBE_ENTRY):
    return _Image(kind, pc, (Text(pc, blob),), 'unit-only')


def leaf_probe():
    words = [0xFF010113, 0x00112623, 0x5A500293, 0x00512023]  # frame, save ra, ninth word
    words += [((0x101 + i) << 20) | ((10 + i) << 7) | 0x13 for i in range(8)]
    for dest in (PUBLISH, FREE):  # pass returned a0 directly to the second leaf
        words.append(jal(PROBE_ENTRY + 4 * len(words), dest))
    words += [0x00C12083, 0x01010113, 0x00008067]  # restore ra, pop, ret
    return probe(pack(f'<{len(words)}I', *words))


HAVE_UNICORN = importlib.util.find_spec('unicorn') is not None


@unittest.skipUnless(HAVE_UNICORN, 'requires Unicorn 2')
class GuestTests(unittest.TestCase):
    def test_leaf_returns_and_holds(self):
        p = ('enter', 'publish', *range(0x101, 0x109), 0x5A5)
        pr = ('return', 'publish', 0x8765)
        f = ('enter', 'free', 0x8765)
        for replies, outcome, events in (
            ((Reply('publish', None),), 'pending-publish', (p, ('pending', 'publish'))),
            ((Reply('publish', 0x8765), Reply('free', None)), 'pending-free',
             (p, pr, f, ('pending', 'free'))),
            ((Reply('publish', 0x8765), Reply('free')), 'returned',
             (p, pr, f, ('return', 'free'), ('exit',))),
        ):
            with self.subTest(outcome=outcome):
                fixture = make_fixture(Case('plumbing', 0, replies=replies))
                trace = run_guest(fixture, leaf_probe())
                self.assertEqual(trace.events, events)
                self.assertEqual(trace.outcome, outcome)
                self.assertEqual(trace.ram, fixture.ram)
                self.assertEqual(len(edges(trace, 'publish-return')), int(outcome != 'pending-publish'))
                self.assertEqual(len(edges(trace, 'free-return')), int(outcome == 'returned'))
                self.assertEqual(len(edges(trace, 'public-return')), int(outcome == 'returned'))

    def test_native_return_guard(self):
        with self.assertRaisesRegex(HarnessError, 'not reached via 0x8400a516'):
            run_guest(make_fixture(CASES['lane0-empty']), probe(RET, 'native', NATIVE_ENTRY))

    def test_candidate_public_entry_guard(self):
        with self.assertRaisesRegex(HarnessError, 'public entry JAL x0'):
            run_guest(make_fixture(CASES['lane0-empty']), probe(RET, 'candidate', NATIVE_ENTRY))

    def test_budget_is_not_a_pending_call_or_return(self):
        loop = probe(bytes.fromhex('6f000000'))
        with self.assertRaisesRegex(HarnessError, 'no authorized terminal boundary'):
            run_guest(make_fixture(CASES['lane0-empty']), loop, instruction_limit=12)

    def test_callee_saved_guard(self):
        clobber = probe(pack('<I', 0x00100413) + RET)
        with self.assertRaisesRegex(HarnessError, 'did not preserve x8'):
            run_guest(make_fixture(CASES['lane0-empty']), clobber)


class SuppliedInputsTests(unittest.TestCase, OwnershipChecks):
    def assert_machine_edges(self, f, t, image):
        candidate = image.kind == 'candidate'
        self.assertEqual([(e.source, e.target) for e in edges(t, 'public-detour')],
                         [(NATIVE_ENTRY, BODY_ENTRY)] if candidate else [])
        for service, pc in (('publish', PUBLISH), ('free', FREE)):
            enters, returns = edges(t, f'{service}-entry'), edges(t, f'{service}-return')
            calls = [c for c in t.calls if c.service == service]
            self.assertEqual(len(enters), len(calls))
            self.assertEqual(len(returns), sum(c.returned for c in calls))
            observed_returns = iter(returns)
            for enter, call in zip(enters, calls, strict=True):
                self.assertEqual(enter.target, pc)
                if not candidate:
                    self.assertEqual(enter.source, NATIVE_JALS[pc])
                    self.assertEqual(enter.abi.ra, enter.source + 4)
                if call.returned:
                    ret = next(observed_returns)
                    self.assertEqual((ret.source, ret.target, ret.abi), (pc, enter.abi.ra, enter.abi))
                    self.assertLess(t.edges.index(enter), t.edges.index(ret))
        public = edges(t, 'public-return')
        if t.outcome == 'returned':
            self.assertEqual(len(public), 1)
            self.assertEqual(t.terminal_pc, STOP)
            self.assertEqual(public[0].abi, t.entry_abi)
            self.assertEqual(t.terminal_abi, t.entry_abi)
            if not candidate:
                self.assertEqual(public[0].source, NATIVE_RET)
        else:
            self.assertEqual(public, [])
            self.assertEqual(t.terminal_pc, PUBLISH if t.outcome == 'pending-publish' else FREE)
            self.assertEqual(t.edges[-1].label, t.outcome.removeprefix('pending-') + '-entry')
        declined = any(c.service == 'publish' and c.returned and c.result != 0 for c in t.calls)
        self.assertEqual([(e.source, e.target) for e in edges(t, 'lane1-refuse-branch')],
                         [(NATIVE_REFUSE, NATIVE_DROP1)] if not candidate and f.case.lane == 1 and declined else [])
        frames = edges(t, 'defer-frame')
        labels = ('defer-site', 'selected-tail', 'lane0-fallthrough', 'native-unwind', 'defer-return')
        chain = [e for e in t.edges if e.label in labels]
        if not declined or f.case.lane != 0:
            self.assertEqual((chain, frames), ([], []))
            return
        self.assertEqual(t.outcome, 'returned')
        self.assertEqual(len(frames), int(candidate))
        before = frames[0].abi if candidate else t.entry_abi
        self.assertEqual([(e.label, e.source, e.target) for e in chain], [
            ('defer-site', image.defer_jump if candidate else NATIVE_REFUSE, DEFER_SITE),
            ('selected-tail', DEFER_SITE, DEFER_TAIL),
            ('lane0-fallthrough', DEFER_TAIL, TAIL_JUMP),
            ('native-unwind', TAIL_JUMP, NATIVE_EPILOGUE),
            ('defer-return', NATIVE_RET, before.ra),
        ])
        self.assertEqual(chain[0].abi.sp, before.sp - FRAME)
        self.assertEqual(dict(chain[0].abi.saved)[25], 0)
        self.assertEqual(chain[-1].abi, before)
        self.assertLess(t.edges.index(edges(t, 'publish-return')[-1]), t.edges.index(chain[0]))

    def check_suite(self, **images):
        for case in CASES.values():
            f = make_fixture(case)
            for name, t in verify_case(f, **images).items():
                with self.subTest(case=case.name, variant=name):
                    self.assert_machine_edges(f, t, images[name])
        for name, records in verify_reoffer(**images).items():
            with self.subTest(case='retained-then-reoffer', variant=name):
                self.assert_reoffer(records)
                for f, t in records:
                    self.assert_machine_edges(f, t, images[name])

    def test_selected_from_stage_loader_views(self):
        cache = os.environ.get('RXP_STAGE_CACHE')
        if cache is None:
            self.skipTest('set RXP_STAGE_CACHE for native integration')
        self.check_suite(native=load_native(cache))

    def test_selected_and_real_primary_candidate(self):
        cache = os.environ.get('RXP_PRIMARY_CACHE')
        if cache is None and os.environ.get('RXP_REBUILD_PRIMARY') != '1':
            self.skipTest('set RXP_PRIMARY_CACHE or RXP_REBUILD_PRIMARY=1 for paired integration')
        native, candidate = load_primary(cache, stage_cache=os.environ.get('RXP_STAGE_CACHE'))
        self.check_suite(native=native, candidate=candidate)


if __name__ == '__main__':
    unittest.main()
