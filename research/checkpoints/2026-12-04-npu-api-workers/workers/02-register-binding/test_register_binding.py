#!/usr/bin/env python3
"""Synthetic capture tests: no project files, native execution, or devices."""
from copy import deepcopy
from hashlib import sha256
import json
import struct
import unittest

from register_binding import Reject, prove


# This serializer and the reply bytes below are test data, not protocol facts.
LAYOUT = dict(bytes=8, op=[2, 1], index=[3, 1], value=[4, 4],
              endian='little', source='synthetic: struct <HBBI')
IND, ACK, CIDX = 0x2000a040, 0x2000a050, 0x2000a048


def wire_bytes(rows):
    return (json.dumps(rows, indent=1) + '\n').encode()


def prefix(rows):
    body = ','.join(json.dumps(row, separators=(',', ':')) for row in rows[:314])
    return sha256(('[' + body + ']').encode('ascii')).hexdigest()


def request(op, index, value):
    return struct.pack('<HBBI', 0x8877, op, index, value).hex()


def owner_inputs():
    rows = [[n, '00', 0, ''] for n in range(1, 340)]
    rows[311] = [312, request(0x18, 0, IND), 0x81, 'ce010001']
    rows[313] = [314, request(0x13, 19, ACK), 0x42, '170023ab']
    observed = dict(indication_regs=IND, indication_ack=ACK)
    changes = [dict(where='wire', serial=n, request=rows[n-1][1], flags=rows[n-1][2],
                    changed={k: [0x41000100, observed[k]]})
               for n, k in ((312, 'indication_regs'), (314, 'indication_ack'))]
    return rows, dict(serial=314, callback_returned=True, physical=False, observed=observed,
                      wire_prefix=prefix(rows), changes=changes)


def wrapped():
    # Slot 1535 starts at ring + (1536 - 1)*8 = ring + 0x2ff8.
    # dw0 carries SID 0x695, initial SN 4094 and ignored bits; five entries
    # ACK SN (4094 + 3) mod 4096 = 1, then (4094 + 4) mod 4096 = 2.
    return dict(entry=0x8400c284, returned=True, rc=0, physical=False, space='bus', events=[
        ['r', 0x8400c2ba, 0x3e901fd4, 4, 1535],
        ['r', 0x8400c2c8, 0x3e902aa0, 4, 0x45670000],
        ['r', 0x8400c2d2, 0x3e904590, 1, 7],
        ['r', 0x8400c2d8, 0x45672ffc, 4, 0xe0000005],
        ['s', 0x8400c934, 0x3e904590, 1, 0],
        ['r', 0x8400c30a, 0x45672ff8, 4, 0xaffed695],
        ['r', 0x8400c30c, 0x45672ffc, 4, 0xe0000005],
        ['r', 0x8400c402, 0x3e904610, 4, ACK],
        ['s', 0x8400c412, ACK, 4, 0x00010695],
        ['r', 0x8400c494, 0x3e904610, 4, ACK],
        ['s', 0x8400c4a0, ACK, 4, 0x00020695],
        ['s', 0x8400c4a8, 0x3e901fd4, 4, 0],
        ['r', 0x8400c4ba, 0x3e903908, 1, 127],
        ['s', 0x8400c4c8, 0x3e903908, 1, 128],
        ['r', 0x8400c4de, 0x3e902a9c, 4, IND],
        ['s', 0x8400c4e0, CIDX, 4, 1535],
        ['s', 0x8400c4e6, 0x3e903908, 1, 0],
    ])


def rebase(cap, addresses):
    for event in cap['events']:
        col = 4 if event[0] == 'r' else 2
        event[col] = addresses.get(event[col], event[col])


class RegisterBinding(unittest.TestCase):
    def setUp(self):
        self.rows, self.owner = owner_inputs()

    def check(self, cap=None):
        return prove(wire_bytes(self.rows), self.owner, LAYOUT, cap)

    def reanchor(self):
        self.owner['wire_prefix'] = prefix(self.rows)
        for change in self.owner['changes']:
            _, change['request'], change['flags'], _ = self.rows[change['serial']-1]

    def test_binding_and_arithmetic(self):
        report = self.check(wrapped())
        x, y = report['setup']['bindings']
        self.assertEqual(x['payload'], (0x18, 0, 0x20000000 + 0xa000 + 0x40))
        self.assertEqual(y['payload'], (0x13, 19, 0x20000000 + 0xa000 + 0x50))
        self.assertEqual([b['cell_address'] for b in (x, y)], [0x3e902a9c, 0x3e904610])
        self.assertEqual([b['derived_setter']['store_pc'] for b in (x, y)], [0x8400ba76, 0x8400d604])
        self.assertEqual((x['setter_trace'], y['setter_trace']), (None, None))
        self.assertEqual((x['reply_flags'], x['reply_hex'], y['reply_flags'], y['reply_hex']),
                         (0x81, 'ce010001', 0x42, '170023ab'))
        self.assertEqual(report['radio']['bus_cpu_index'], 0x2000a048)
        self.assertEqual(report['radio']['cold_selector15_init']['value'], 3*512 - 1)
        self.assertEqual([row[4] for row in report['completion']['retired'] if row[2] == ACK],
                         [0x10695, 0x20695])
        host = report['host_rx']
        self.assertEqual(host['end_exclusive'], 0x1ec13000)
        self.assertEqual([(r['selected_dt_index'], r['gic_intid'], r['bit_mask']) for r in host['routes']],
                         [(9, 150, 65536), (10, 151, 131072)])
        self.assertIsNone(host['status_address'])
        self.assertIsNone(host['mask_address'])
        self.assertFalse(report['electrical_irq_observed'])

    def test_full_owner_and_optional_setter_trace(self):
        self.owner.update(wire339=sha256(wire_bytes(self.rows)).hexdigest(), hardware=False,
                          matched_replies=339, after_339=self.owner['observed'],
                          wire_table_offsets=dict(indication_regs=0x2a9c, indication_ack=0x4610),
                          setter_trace=[[312, 0x8400b94e, IND, 8, 0x8400ba76, 0x3e902a9c, 4, IND],
                                        [314, 0x8400d5da, ACK, 3, 0x8400d604, 0x3e904610, 4, ACK]])
        self.assertEqual(self.check()['setup']['anchor'], 339)
        self.owner['setter_trace'][1][3] = 19  # Wire selector is not native a1.
        with self.assertRaisesRegex(Reject, 'native setter trace'):
            self.check()

    def test_wrong_wire_serial_even_if_reanchored(self):
        self.rows[311][0] = 313
        self.reanchor()
        with self.assertRaisesRegex(Reject, 'wrong wire serial'):
            self.check()

    def test_swapped_wire_addresses_even_if_reanchored(self):
        self.rows[311][1], self.rows[313][1] = request(0x18, 0, ACK), request(0x13, 19, IND)
        self.reanchor()
        with self.assertRaisesRegex(Reject, 'wrong #312 payload'):
            self.check()

    def test_wrong_owner_pointer(self):
        self.owner['changes'][1]['changed']['indication_ack'][1] = IND
        with self.assertRaisesRegex(Reject, 'wrong indication_ack pointer'):
            self.check()

    def test_reply_binding_checks_body_and_flags(self):
        self.rows[313][3] = '170023ac'
        with self.assertRaisesRegex(Reject, 'wire/reply hash'):
            self.check()
        self.rows[313][2] ^= 1
        self.owner['wire_prefix'] = prefix(self.rows)  # Change still names old flags.
        with self.assertRaisesRegex(Reject, 'not tied to the request/reply'):
            self.check()

    def test_register_base_vs_cpu_index(self):
        trace = wrapped()
        trace['events'][15][2] = IND
        with self.assertRaisesRegex(Reject, 'expected s PC 0x8400c4e0'):
            self.check(trace)
        self.rows[311][1] = request(0x18, 0, CIDX)
        self.reanchor()
        with self.assertRaisesRegex(Reject, 'wrong #312 payload'):
            self.check()

    def test_reject_host_producer_in_place_of_ack(self):
        producer = 0x46600000 + 0x188  # Synthetic host MMIO, not a board address.
        trace = wrapped()
        trace['events'][8][2] = producer
        with self.assertRaisesRegex(Reject, 'expected s PC 0x8400c412'):
            self.check(trace)
        rebase(trace, {ACK: producer})  # Even with all ACK reads/stores redirected.
        with self.assertRaisesRegex(Reject, 'wrong ACK pointer'):
            self.check(trace)

    def test_reject_wrong_completion_evidence(self):
        for i, col, value, reason in ((2, 4, 6, 'stale indication'),
                                      (6, 4, 0xe0000004, 'unstable indication'),
                                      (8, 3, 2, 'expected s PC'),
                                      (10, 4, 0x30695, 'retired value'),
                                      (14, 4, ACK, 'wrong indication register base')):
            with self.subTest(event=i):
                trace = wrapped()
                trace['events'][i][col] = value
                with self.assertRaisesRegex(Reject, reason):
                    self.check(trace)
        trace = wrapped()
        trace['events'].pop()
        with self.assertRaisesRegex(Reject, 'missing s'):
            self.check(trace)

    def test_declared_aperture_and_unmapped_fixture(self):
        trace = wrapped()
        rebase(trace, {IND: 0x5200a040, CIDX: 0x5200a048, ACK: 0x5200a050})
        trace.update(space='fixture', aperture=dict(base=0x52000000, bytes=0xa054, source='synthetic aperture'))
        self.assertEqual(self.check(trace)['completion']['projected']['cpu_index'], 0x5200a048)
        trace['aperture']['bytes'] -= 1
        with self.assertRaisesRegex(Reject, 'invalid fixture aperture'):
            self.check(trace)
        del trace['aperture']
        rebase(trace, {0x5200a040: 0x550400c0, 0x5200a048: 0x550400c8, 0x5200a050: 0x55040000})
        actual = self.check(trace)['completion']
        self.assertIsNone(actual['projected'])
        self.assertEqual(actual['observed_ack_pointer'], 0x55040000)

    def test_unmeasured_stays_unmeasured(self):
        self.assertEqual(self.check()['scope'], 'setup-only')
        self.assertIsNone(self.check()['completion'])
        trace = wrapped()
        trace['events'] = [
            ['r', 0x8400c2ba, 0x3e901fd4, 4, 23],
            ['r', 0x8400c2c8, 0x3e902aa0, 4, 0x45670000],
            ['r', 0x8400c2d2, 0x3e904590, 1, 2],
            ['r', 0x8400c2d8, 0x456700bc, 4, 0x40000000],
            ['r', 0x8400c30a, 0x456700b8, 4, 0x01230101],
            ['r', 0x8400c30c, 0x456700bc, 4, 0x40000000],
            ['s', 0x8400c4a8, 0x3e901fd4, 4, 24],
            ['r', 0x8400c4ba, 0x3e903908, 1, 4],
            ['s', 0x8400c4c8, 0x3e903908, 1, 5],
        ]
        actual = self.check(trace)['completion']
        self.assertIsNone(actual['observed_ack_pointer'])
        self.assertIsNone(actual['observed_ind_register_base'])
        self.assertEqual(len(actual['retired']), 2)


if __name__ == '__main__':
    unittest.main()
