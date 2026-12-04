"""Synthetic trace and packet fixtures only; no IRQ or emulator operations."""

from copy import deepcopy
from hashlib import sha256
import json
import unittest

import mailbox_alias as m


# Fixture values, not claims about the selected native version or capability mask.
VERSION, CAPS = 2, 0x15


def word_access(address, width=4, op='read'):
    return dict(address=address, width=width, op=op, pc=0x84040104)


class MailboxAliasTest(unittest.TestCase):
    def setUp(self):
        q = [63, 0, 0x3243514E, VERSION, 80, 2, 1, 10, 11,
             0, 0, 0, 0, 0, 0, 0, 3, 20, 21, 0]
        r = q.copy()
        r[2], r[10], r[11] = 0x3252514E, CAPS, 0xff
        request, reply = m.WORDS.pack(*q), m.WORDS.pack(*r)
        self.row = [9, request.hex(), 7, reply.hex()]
        self.capture = dict(
            serial=9, request_sha256=sha256(request).hexdigest(),
            reply_sha256=sha256(reply).hexdigest(), reply_flags=7,
            plan=dict(request_base=0x83000000, request_bytes=256),
            irq=dict(source=8, hart=0, input_reads=[
                dict(address=reg, width=4, op='read', value=value)
                for reg, value in ((0x1EC0C03C, 1), (0x1EC0C034, 80), (0x1EC0C030, 0x83000000))
            ]),
            trace=dict(entries=[
                dict(event=m.STOP_PATH[0], pc=0x84040100, a3=0x43000000, a4=80),
                dict(event=m.STOP_PATH[1], pc=0x84040200),
                dict(event='inline_close_store', pc=0x8404098A, stored=1),
                dict(event=m.STOP_PATH[2], pc=0x84040300),
            ], other_bus_accesses=[
                word_access(0x43000000 + offset, op='write' if offset == 0x4c else 'read')
                for offset in (0, 4, 0x28, 0x30, 0x34, 0x3c, 0x4c)
            ]),
        )

    def check(self, row=None, capture=None):
        return m._reconcile(self.row if row is None else row,
                            self.capture if capture is None else capture,
                            version=VERSION, caps=CAPS)

    def input_value(self, reg):
        return next(r for r in self.capture['irq']['input_reads'] if r['address'] == reg)

    def test_bounded_packet_and_independent_flags(self):
        result = self.check()
        self.assertEqual(result['host_packet_span'], [0x83000000, 0x83000050])
        self.assertEqual(result['cpu_packet_span'], [0x43000000, 0x43000050])
        self.assertEqual((result['gate_a3'], result['gate_a4']), (0x43000000, 80))
        self.assertEqual(result['plan_bytes'], 256)
        self.assertEqual((result['api'], result['request_magic'], result['reply_magic']),
                         (0, 0x3243514E, 0x3252514E))
        self.assertEqual((result['incoming_flags'], result['function'], result['outgoing_flags']), (1, 0, 7))
        self.assertEqual(result['caps'], CAPS)
        self.assertFalse(result['authorizes_reclaim_or_restart'])

    def test_incoming_address_is_exact_not_mask_equivalence(self):
        incoming = self.input_value(m.ADDR_REG)
        for address in (0, 0x03000000, 0x43000000, 0xC3000000, 0x83000001,
                        0x83000004, 0x1EC0C030, 0x183000000, True):
            with self.subTest(address=address):
                incoming['value'] = address
                with self.assertRaises(m.AliasError):
                    self.check()

    def test_plan_and_length_are_independent(self):
        for length in (0, 76, 84, 256, 257, 0x100000050):
            with self.subTest(length=length):
                self.input_value(m.LENGTH_REG)['value'] = length
                with self.assertRaises(m.AliasError):
                    self.check()
        self.input_value(m.LENGTH_REG)['value'] = 80
        self.capture['plan']['request_bytes'] = 80
        with self.assertRaisesRegex(m.AliasError, 'plan window'):
            self.check()

    def test_flags_do_not_select_by_return_value(self):
        for bad in (0, 7, 0x801):
            with self.subTest(flags=bad):
                self.input_value(m.FLAGS_REG)['value'] = bad
                with self.assertRaisesRegex(m.AliasError, 'incoming function-0 flags'):
                    self.check()
        self.input_value(m.FLAGS_REG)['value'] = 1
        self.row[2] = self.capture['reply_flags'] = 3
        with self.assertRaisesRegex(m.AliasError, 'return flags'):
            self.check()

    def test_wrong_irq_or_register_set(self):
        irq = self.capture['irq']
        irq['source'] = 9
        with self.assertRaisesRegex(m.AliasError, 'mailbox IRQ'):
            self.check()
        irq['source'] = 8
        read = irq['input_reads'].pop()
        with self.assertRaisesRegex(m.AliasError, 'incomplete mailbox input'):
            self.check()
        read['address'] = m.FLAGS_REG
        irq['input_reads'].append(read)
        with self.assertRaisesRegex(m.AliasError, 'unexpected mailbox input'):
            self.check()

    def test_footprint_does_not_supply_missing_gate_registers(self):
        trace = self.capture['trace']
        self.assertEqual(m.prefix_candidate(trace), (0x43000000, 0x43000050))
        gate = trace['entries'][0]
        del gate['a3']  # The later inline 'stored' value cannot replace this.
        with self.assertRaisesRegex(m.AliasError, 'gate entry a3'):
            self.check()
        gate['a3'] = 0x43000000
        gate['a4'] = 256
        with self.assertRaisesRegex(m.AliasError, 'wrong packet pointer or length'):
            self.check()

    def test_whole_span_and_unrelated_bus_accesses(self):
        samples = [
            (0x4300004c, 8, 'unmodeled bus span'),  # begins inside, ends outside
            (0x43000050, 4, 'unmodeled bus span'),
            (0x430000fc, 4, 'unmodeled bus span'),  # within backing but not this packet
            (0x43000001, 4, 'not a traced packet word'),
            (0x83000000, 4, 'unmodeled bus span'),
            (0x1EC0C030, 4, 'mailbox register access'),
            (0x0C200004, 4, 'unmodeled bus span'),  # PLIC fixture register
            (0x83038000, 4, 'unmodeled bus span'),  # no broad host-memory exception
            (0xfffffffc, 8, 'wrapping access'),
        ]
        for address, width, reason in samples:
            with self.subTest(address=address, width=width):
                capture = deepcopy(self.capture)
                capture['trace']['other_bus_accesses'].append(word_access(address, width))
                with self.assertRaisesRegex(m.AliasError, reason):
                    self.check(capture=capture)
        self.capture['trace']['other_bus_accesses'].pop()
        with self.assertRaisesRegex(m.AliasError, 'missing packet footprint endpoints'):
            self.check()

    def test_truncated_padded_and_nonhex_frames(self):
        for text in (self.row[1][:-2], self.row[1] + '00' * 176, 'z' + self.row[1][1:]):
            with self.subTest(length=len(text)):
                row = self.row.copy()
                row[1] = text
                with self.assertRaisesRegex(m.AliasError, 'exactly 80'):
                    self.check(row=row)

    def test_other_envelopes_and_corrupt_control_words(self):
        for side, index, value, reason in (
            (1, 0, 16, 'envelope'), (1, 1, 2, 'envelope'), (1, 2, 0x3253434E, 'envelope'),
            (3, 2, 0x3243514E, 'envelope'), (1, 3, 1, 'version'), (1, 4, 256, 'size'),
            (1, 5, 3, 'not STOP'), (1, 16, 2, 'not STOP'), (3, 10, CAPS ^ 1, 'capabilities'),
        ):
            with self.subTest(side=side, index=index):
                row = self.row.copy()
                words = list(m.WORDS.unpack(bytes.fromhex(row[side])))
                words[index] = value
                row[side] = m.WORDS.pack(*words).hex()
                with self.assertRaisesRegex(m.AliasError, reason):
                    self.check(row=row)

    def test_wire_pin_and_same_run_content_link(self):
        with self.assertRaisesRegex(m.AliasError, 'unidentified wire bytes'):
            m.verify_selected(json.dumps([self.row]).encode(), self.capture)
        self.capture['reply_sha256'] = '0' * 64
        with self.assertRaisesRegex(m.AliasError, 'different captured reply_sha256'):
            self.check()


if __name__ == '__main__':
    unittest.main()
