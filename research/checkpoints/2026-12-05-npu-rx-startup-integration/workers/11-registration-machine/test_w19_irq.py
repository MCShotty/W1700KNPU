#!/usr/bin/env python3
"""Reproduce the listing/C11 comparison offline: python3 -B test_w19_irq.py."""
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest

from w19_irq_oracle import (
    Bus, CORE0, DEFAULT, ENTRIES, Entry, Fault, GP0, GP1, Hosted,
    LISTING_SHA256, LOGGER, MASK32, OCCUPIED_FMT, OTHER, RANGE_FMT, REGISTER,
    ROUTE, ROUTE_NAME, SLOT_NAME, SP, STOP, WRAP, decode, initial_reg,
    logger_result, native, slot, u32,
)

UART = 0x840047A0  # s7:320 explicit value
MAILBOX_TOKEN = 0x841FF000  # s7:30 sentinel VALUE only; not s7's ISR or executable here
OLD = 0x86000200  # synthetic opaque occupied pointer


def twins(**kwargs):
    return Bus(**kwargs), Bus(**kwargs)


def route_contract(before, source):
    """Independent field expectation; never called by the native interpreter."""
    word, bit = divmod(source + 1, 32)
    other, core = 0x0C003000 + word*4, 0x0C002000 + word*4
    mask = 2**bit
    updated = before[core] | mask
    return updated, [('r', other, 4, before[other]), ('w', other, 4, before[other] & ~mask),
                     ('r', core, 4, before[core]), ('w', core, 4, updated)]


def supported_contract(bus, ep, source, cb):
    events = []
    calls = bus.calls

    def diagnostic(*args):
        ret = logger_result(calls + len(events) - sum(e[0] != 'call' for e in events))
        events.append(('call', LOGGER, len(args), args, ret))
        return ret

    if source > 191:
        for name in {REGISTER: (SLOT_NAME,), ROUTE: (ROUTE_NAME,), WRAP: (SLOT_NAME, ROUTE_NAME)}[ep]:
            result = diagnostic(RANGE_FMT, name, source, 191)
        return result, events
    if not (0 <= source <= 191 and (ep == ROUTE or cb not in (0, DEFAULT))):
        raise ValueError('out of contract: make a separate exclusion test')
    result = source
    if ep != ROUTE:
        target = bus.gp + 0x4A8 + 4*source
        old = bus.words[target]
        events.append(('r', target, 4, old))
        if old in (0, DEFAULT):
            events.append(('w', target, 4, cb))
        else:
            result = diagnostic(OCCUPIED_FMT, source)
    if ep != REGISTER:
        result, route = route_contract(bus.words, source)
        events.extend(route)
    return result, events


class Qualification(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = TemporaryDirectory(prefix='w19-irq-')
        cls.addClassCleanup(tmp.cleanup)
        cls.host = Hosted(Path(tmp.name), repo=os.environ.get('W19_REPO'))
        cls.counts = Counter()
        cls.transcript = sha256()

    def record(self, group, *payload):
        self.counts[group] += 1
        row = json.dumps((group, *payload), separators=(',', ':')).encode('ascii')
        self.transcript.update(row + b'\n')

    def entry_and_stack(self, result, ep, source, cb):
        src, s0 = u32(source), initial_reg(8)
        entries = (Entry(ep, src, cb, SP, STOP, s0),)
        frame = ()
        if ep == WRAP:
            entries += (Entry(REGISTER, src, cb, SP-16, 0x8400325E, src),
                        Entry(ROUTE, src, 0, SP, STOP, s0))
            frame = (('w', 0x84003256, SP-8, 4, s0), ('w', 0x84003258, SP-4, 4, STOP),
                     ('r', 0x84003260, SP-8, 4, s0), ('r', 0x84003262, SP-4, 4, STOP))
        self.assertEqual(result.entries, entries)
        self.assertEqual(result.stack, frame)

    def compare(self, group, pair, ep, source, cb):
        nbus, hbus = pair
        before, csrs = nbus.words.copy(), nbus.csrs.snapshot()
        self.assertEqual(hbus.words, before)
        self.assertEqual(hbus.csrs.snapshot(), csrs)
        self.assertEqual(nbus.calls, hbus.calls)
        expect_a0, expect_events = supported_contract(nbus, ep, source, cb)
        n0, h0 = len(nbus.events), len(hbus.events)
        nr = native(nbus, ep, source, cb)
        hr = self.host.run(hbus, ep, source, cb)
        n_events, h_events = nbus.events[n0:], hbus.events[h0:]
        self.assertEqual((nr.a0, n_events), (hr, h_events))
        self.assertEqual((nr.a0, n_events), (expect_a0, expect_events))
        self.entry_and_stack(nr, ep, source, cb)
        self.assertEqual(nbus.csrs.snapshot(), csrs)
        self.assertEqual(hbus.csrs.snapshot(), csrs)
        # All modeled words, not just the touched slot and window. CSR
        # attempts (even value-preserving) would fail the trace equality.
        for event in expect_events:
            if event[0] == 'w':
                _, addr, _, value = event
                before[addr] = value
        self.assertEqual(nbus.words, before)
        self.assertEqual(hbus.words, before)
        self.record(group, ep, nbus.gp, source, cb, nr.a0, csrs, n_events)
        return nr.a0, n_events

    def test_all_supported_fields_with_slot_and_mask_seeds(self):
        for ep in ENTRIES:
            for source in range(192):
                cb = UART if source % 2 == 0 else MAILBOX_TOKEN
                for mode, old in enumerate((0, DEFAULT, OLD)):
                    with self.subTest(entry=hex(ep), source=source, seed=mode):
                        gp = GP0 if (source + mode) % 2 == 0 else GP1
                        pair = twins(gp=gp, palette=mode, previous={source: old})
                        self.compare('supported-exhaustive', pair, ep, source, cb)

    def test_literal_mask_fields(self):
        # ID=source+1: not source; the last source needs word 6, not 5.
        fields = ((0, 0x00, 0x00000002), (30, 0x00, 0x80000000), (31, 0x04, 1),
                  (32, 0x04, 2), (190, 0x14, 0x80000000), (191, 0x18, 1))
        for source, offset, mask in fields:
            with self.subTest(source=source):
                pair = twins()
                for bus in pair:
                    bus.words[OTHER+offset] = MASK32  # seed, not a guest write
                a0, trace = self.compare('literal-mask-fields', pair, ROUTE, source, UART)
                self.assertEqual(a0, mask)
                self.assertEqual(trace, [('r', OTHER+offset, 4, MASK32),
                                         ('w', OTHER+offset, 4, MASK32 ^ mask),
                                         ('r', CORE0+offset, 4, 0), ('w', CORE0+offset, 4, mask)])

    def test_boot_shaped_registration_only_and_duplicate(self):
        # s7:319-320 ordering; replace the imported ISR with an inert word.
        pair = twins(palette=1, slot_fill=DEFAULT)
        for bus in pair:
            for i in range(7):
                bus.words[CORE0 + 4*i] = int(i == 0)
        for source in (22, *range(8, 15)):
            cb = UART if source == 22 else MAILBOX_TOKEN
            a0, _ = self.compare('boot-shaped', pair, WRAP, source, cb)
            if source == 22:
                self.assertEqual(a0, 0x00800001)
            elif source == 8:
                self.assertEqual(a0, 0x00800201)
        self.assertEqual(pair[0].words[CORE0], 0x0080FE01)
        self.assertEqual(pair[0].words[OTHER], 0xFF7F01FF)
        # Equal-pointer duplicate is still occupied. Despite the logger,
        # the wrapper routes, issuing both stores even when idempotent.
        a0, events = self.compare('boot-shaped', pair, WRAP, 8, MAILBOX_TOKEN)
        addr = slot(GP0, 8)
        self.assertEqual(events[:2], [('r', addr, 4, MAILBOX_TOKEN),
                                     ('call', LOGGER, 2, (OCCUPIED_FMT, 8), 0xD1A60031)])
        self.assertEqual([e for e in events if e[0] == 'w'],
                         [('w', OTHER, 4, 0xFF7F01FF), ('w', CORE0, 4, 0x0080FE01)])
        self.assertEqual(a0, 0x0080FE01)

    def test_upper_signed_range_and_two_diagnostics(self):
        for source in (192, 0x7FFFFFFF):
            for ep in ENTRIES:
                for cb in (UART, 0, DEFAULT):
                    with self.subTest(source=source, entry=hex(ep), cb=hex(cb)):
                        a0, events = self.compare('upper-diagnostics', twins(palette=2), ep, source, cb)
                        self.assertTrue(all(e[0] == 'call' for e in events))
                        if ep == WRAP:
                            self.assertEqual(events,
                                [('call', LOGGER, 4, (RANGE_FMT, SLOT_NAME, source, 191), 0xD1A60031),
                                 ('call', LOGGER, 4, (RANGE_FMT, ROUTE_NAME, source, 191), 0xD1A60132)])
                            self.assertEqual(a0, 0xD1A60132)

    def host_refuses(self, hbus, ep, source, cb):
        words, csrs = hbus.words.copy(), hbus.csrs.snapshot()
        self.assertEqual(self.host.run(hbus, ep, source, cb), u32(source))
        self.assertEqual(hbus.events, [])
        self.assertEqual(hbus.calls, 0)
        self.assertEqual(hbus.words, words)
        self.assertEqual(hbus.csrs.snapshot(), csrs)

    def test_excluded_null_and_default_really_differ(self):
        for ep in (REGISTER, WRAP):
            for cb in (0, DEFAULT):
                with self.subTest(entry=hex(ep), cb=hex(cb)):
                    nbus, hbus = twins(previous={8: OLD}, palette=2)
                    old = nbus.words.copy()
                    expect = [('w', slot(GP0, 8), 4, cb)]  # no native load of occupied slot
                    a0 = 8
                    if ep == WRAP:
                        a0, route = route_contract(old, 8)
                        expect.extend(route)
                    nr = native(nbus, ep, 8, cb)
                    self.entry_and_stack(nr, ep, 8, cb)
                    self.assertEqual((nr.a0, nbus.events), (a0, expect))
                    self.assertEqual(nbus.words[slot(GP0, 8)], cb)
                    self.host_refuses(hbus, ep, 8, cb)
                    self.assertNotEqual(nbus.words, hbus.words)
                    self.record('excluded-null-default', ep, cb, nr.a0, nbus.events, hbus.events)

    def test_evidenced_negative_arithmetic_stops_at_model_boundary(self):
        for ep in (REGISTER, WRAP):
            for cb in (UART, 0, DEFAULT):
                with self.subTest(entry=hex(ep), cb=hex(cb)):
                    nbus, hbus = twins()
                    before = nbus.words.copy()
                    pc, verb = ('0x84003128', 'read') if cb == UART else ('0x84003132', 'write')
                    message = f'{pc}: unmodeled {verb} 0x420014a4/4'  # gp+0x4a8-4
                    with self.assertRaisesRegex(Fault, '^' + re.escape(message) + '$'):
                        native(nbus, ep, -1, cb)
                    self.assertEqual(nbus.events, [])
                    self.assertEqual(nbus.words, before)
                    self.host_refuses(hbus, ep, -1, cb)
                    self.record('negative-model-faults', ep, -1, cb, message)
        nbus, hbus = twins()
        message = '0x84003218: unmodeled read 0x0c002ffc/4'
        with self.assertRaisesRegex(Fault, '^' + re.escape(message) + '$'):
            native(nbus, ROUTE, -2, UART)  # srai(-1,5)*4 = -4
        self.assertEqual(nbus.events, [])
        self.host_refuses(hbus, ROUTE, -2, UART)
        self.record('negative-model-faults', ROUTE, -2, UART, message)

    def test_evidenced_negative_route_inside_storage(self):
        nbus, hbus = twins()
        for bus in (nbus, hbus):
            bus.words[OTHER] = MASK32
        nr = native(nbus, ROUTE, -1, UART)  # wraps source+1 to 0
        self.entry_and_stack(nr, ROUTE, -1, UART)
        self.assertEqual(nr.a0, 1)
        self.assertEqual(nbus.events, [('r', OTHER, 4, MASK32), ('w', OTHER, 4, MASK32-1),
                                       ('r', CORE0, 4, 0), ('w', CORE0, 4, 1)])
        self.host_refuses(hbus, ROUTE, -1, UART)
        self.record('excluded-negative-route', nr.a0, nbus.events, hbus.events)

    def test_model_guards_no_claim_fetch_or_unrecognized_csr(self):
        bus = Bus(palette=1)
        with self.assertRaisesRegex(Fault, 'unmodeled read'):
            bus.read(OTHER+1, 4)
        with self.assertRaisesRegex(Fault, 'unmodeled write'):
            bus.write(CORE0, 2, 1)
        with self.assertRaisesRegex(Fault, 'unmodeled write'):
            bus.write(0x0C200004, 4, 1)  # denied by the model, not a completion
        with self.assertRaisesRegex(Fault, 'unmodeled routine'):
            native(bus, MAILBOX_TOKEN, 8, UART)
        with self.assertRaisesRegex(Fault, 'budget exhausted'):
            native(bus, WRAP, 8, UART, budget=1)
        with self.assertRaisesRegex(Fault, 'unsupported instruction'):
            decode(ROUTE, 'csrrw', 'zero,0x300,a0')
        with self.assertRaisesRegex(Fault, 'unmodeled CSR'):
            bus.csrs.write(0x344, 0x800)  # no pending model
        with self.assertRaisesRegex(Fault, 'unmodeled helper'):
            bus.call(MAILBOX_TOKEN, 2, OCCUPIED_FMT, 8, 0, 0)
        self.assertEqual(bus.events, [])

    def test_audited_csr_storage_observes_even_idempotent_write(self):
        # Harness control only. Neither comparison path executes a CSR op.
        bus = Bus(palette=1)
        before = bus.csrs.snapshot()
        self.assertEqual(bus.csrs.read(0x300), 8)
        bus.csrs.write(0x300, 8)
        self.assertEqual(bus.csrs.snapshot(), before)
        self.assertEqual(bus.events, [('csr-r', 0x300, 4, 8), ('csr-w', 0x300, 4, 8)])

    def test_host_rejects_callback_fault_before_comparison(self):
        bus = Bus()
        del bus.words[OTHER]  # deliberately incomplete synthetic route storage
        with self.assertRaisesRegex(Fault, 'missing modeled word 0x0c003000'):
            self.host.run(bus, ROUTE, 8, UART)
        self.assertEqual(bus.events, [])  # bridge suppresses further calls after first fault


if __name__ == '__main__':
    result = unittest.main(verbosity=2, exit=False).result
    if result.wasSuccessful() and getattr(Qualification, 'counts', None):
        print(json.dumps({
            'scope': 'isolated listing semantics and hosted C11; logger modeled; no IRQ delivery',
            'cases_evaluated': dict(Qualification.counts),
            'ordered_observations_sha256': Qualification.transcript.hexdigest(),
            's2_s3_s4_listing_sha256': LISTING_SHA256,
            'host_input_sha256': Qualification.host.inputs,
        }, sort_keys=True))
    raise SystemExit(0 if result.wasSuccessful() else 1)
