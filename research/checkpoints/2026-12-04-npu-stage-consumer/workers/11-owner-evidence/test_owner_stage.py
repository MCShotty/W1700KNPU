#!/usr/bin/env python3
"""Synthetic stage mutations against the selected read-only OWNER and cold receipts."""
import argparse
from copy import deepcopy
from hashlib import sha256
import json
import re
import unittest

import verify_owner_stage as verifier


def blob(value):
    return json.dumps(value).encode('utf-8')


def hash_bytes(raw):
    return sha256(raw).hexdigest()


def fixture(owner_raw):
    owner = json.loads(owner_raw)
    # Independent fixture choices for gate, cursor, budget and FIFO content (not observations).
    layout = dict(start=[0x3e904708, 4], mode=[0x3e9046f8, 1], service=[0x3e9046f0, 4],
                  feature=[0x3e90472c, 1], budget=[0x3e9021f0, 2], fifo=[0x3e904594, 4],
                  producer=[0x3e902ac4, 2], consumer=[0x3e902a7a, 2], stats=[0x3e901f18, 4],
                  admission=[0x3e906104, 4])
    ring = bytes(8) + b'\x01' + bytes(128*12-9)

    def sample(n, phase):
        t = (n, phase)
        c = dict.fromkeys(layout, 0)
        f = counters = None
        if t >= (2, 0):
            c.update(start=2, mode=3)
        if t >= (301, 1):
            c['feature'] = 1
        if t >= (305, 0):
            c['budget'] = 5
        if t >= (305, 1):
            c.update(fifo=0x3e8a9670, stats=0x3e8614e0, producer=127, consumer=127)
            f = dict(sha256=hash_bytes(ring), first=ring[:12].hex(), last=ring[-12:].hex(), owned=1)
            counters = {hex(off): 0 for off in (0x88, *range(0x98, 0xc4, 4))}
        if t >= (338, 1):
            c.update(service=2, budget=9, producer=0, consumer=0)
        return dict(cells=c, fifo=f, counters=counters)

    points = {str(n): dict(before=sample(n, 0), after=sample(n, 1))
              for n in (1, 301, 312, 314, 337, 338, 339)}
    changes = [{('serial' if phase else 'before_serial'): n, 'observed': sample(n, phase)}
               for n, phase in ((2, 0), (301, 1), (305, 0), (305, 1), (338, 1))]
    return dict(source_lock=owner['pin']['lock'], wire_sha256=owner['wire339'],
                owner_sha256=hash_bytes(owner_raw), matched_replies=339, layout=layout,
                changes=changes, points=points, terminal=sample(339, 1),
                parked=[1]*8, drain=[0]*13, admission=0, experimental=False, hardware=False)


class Tests(unittest.TestCase):
    inputs = None

    @classmethod
    def setUpClass(cls):
        if cls.inputs is None:
            raise unittest.SkipTest('invoke this file with OWNER.json READER_BOOT.json HART6.json')
        cls.owner, cls.boot, cls.h6, cls.wire = cls.inputs

    def setUp(self):
        self.s = fixture(self.owner)

    def verify(self, *, wire=None):
        return verifier.verify(blob(self.s), self.owner, self.boot, self.h6, wire)

    def rejects(self, field):
        with self.assertRaisesRegex(verifier.Rejection, re.escape(field)):
            self.verify()

    def test_reconstruct_and_classify(self):
        r = self.verify()
        self.assertEqual(r['pins']['checked_transcript_rows'], 0)
        t = r['stage']
        self.assertEqual(t['reconstructed_wire_boundaries'], 678)
        self.assertEqual([e['at'] for e in t['changes']],
                         ['2.before', '301.after', '305.before', '305.after', '338.after'])
        self.assertEqual(t['gate_first_sample_passing'],
                         dict(startup='338.after', outer_mode='2.before', staging_feature='301.after'))
        self.assertEqual(t['changes'][-1]['cells'],
                         dict(service=[0, 2], budget=[5, 9], producer=[127, 0], consumer=[127, 0]))
        self.assertEqual(t['terminal']['fifo']['owned'], 1)  # equal cursors do not mean empty
        self.assertEqual(t['after_339_to_terminal'], {})
        cfg = r['selected_configuration']
        self.assertEqual(cfg['ram']['staging1']['at'], '305.after')
        self.assertEqual(cfg['ram']['indication_ring']['at'], '313.after')
        self.assertEqual(cfg['posted_mmio_addresses']['indication_regs']['at'], '312.after')
        self.assertEqual(cfg['posted_mmio_addresses']['indication_ack']['value'], '0x2000a050')
        self.assertEqual(r['assessment']['serving'], 'not demonstrated')
        self.assertEqual(r['cold_reader']['service'], 0)
        self.assertEqual(r['cold_reader']['hart6_parked'], [0, 1])

    def test_every_stage_link_and_terminal_claim(self):
        good = self.s
        for field, false in dict(source_lock='0'*64, wire_sha256='0'*64, owner_sha256='0'*64,
                                 matched_replies=338, hardware=True, experimental=True,
                                 parked=[1]*7+[0], drain=[0]*12+[1], admission=1).items():
            with self.subTest(field=field):
                self.s = dict(good, **{field: false})
                self.rejects(f'OWNER_STAGE.{field}')
        self.s = deepcopy(good)
        self.s['layout']['budget'][1] = 4
        self.rejects('OWNER_STAGE.layout.budget[1]')

    def test_all_owner_pins_are_independent(self):
        for key in json.loads(self.owner)['pin']:
            with self.subTest(pin=key):
                owner = json.loads(self.owner)
                owner['pin'][key] = '0'*64
                forged = blob(owner)
                stage = dict(self.s, source_lock=owner['pin']['lock'], owner_sha256=hash_bytes(forged))
                with self.assertRaisesRegex(verifier.Rejection, re.escape('OWNER.pin.' + key)):
                    verifier.verify(blob(stage), forged, self.boot, self.h6)

    def test_owner_handoff_cannot_be_self_pinned(self):
        owner = json.loads(self.owner)
        owner['handoff']['rro-ind']['radio_readback'] ^= 4
        forged = blob(owner)
        with self.assertRaisesRegex(verifier.Rejection, r'OWNER\.handoff\.rro-ind\.radio_readback'):
            verifier.verify(blob(dict(self.s, owner_sha256=hash_bytes(forged))), forged, self.boot, self.h6)

    def rejects_owner(self, owner_raw, field, reason=''):
        # Rebind the stage hash so a stage-link mismatch cannot mask a bad OWNER.
        stage = dict(self.s, owner_sha256=hash_bytes(owner_raw))
        with self.assertRaisesRegex(verifier.Rejection, '^' + re.escape(f'{field}: {reason}')):
            verifier.verify(blob(stage), owner_raw, self.boot, self.h6)

    def test_owner_file_bytes_are_pinned(self):
        rewritten = self.owner + b'\n'
        self.assertEqual(json.loads(rewritten), json.loads(self.owner))
        self.rejects_owner(rewritten, 'OWNER.json.sha256')

    def test_each_owner_request_preserves_the_tail_and_padding(self):
        owner = json.loads(self.owner)
        wires = [(i, row) for i, row in enumerate(owner['changes']) if row['where'] == 'wire']
        self.assertEqual([row['serial'] for _, row in wires], [4, 6, 300, 304, 305, 312, 313, 314])
        for i, row in wires:
            original = row['request']
            prefix = original[:-2]
            if row['serial'] >= 300:
                self.assertEqual(original[-2:], '00')  # captured padding, not a synthesized request
            changed_last = f'{int(original[-2:], 16) ^ 1:02x}'
            for case, bad, reason in (
                ('modified last byte', prefix + changed_last, 'decoded request SHA-256 mismatch'),
                ('truncated last byte', prefix, 'expected lower-case byte hex'),
            ):
                with self.subTest(serial=row['serial'], case=case):
                    row['request'] = bad
                    self.rejects_owner(blob(owner), f'OWNER.changes[{i}].request', reason)
            row['request'] = original

    def test_owner_request_format(self):
        owner = json.loads(self.owner)
        row = owner['changes'][3]
        original = row['request']
        for case, bad in (
            ('wrong type', 256), ('non-hex', original[:-2] + 'zz'),
            ('uppercase', original.upper()), ('whitespace', original[:-2] + '  '),
            ('odd length', original[:-1]),
        ):
            with self.subTest(case=case):
                row['request'] = bad
                self.rejects_owner(blob(owner), 'OWNER.changes[3].request', 'expected lower-case byte hex')

    def test_owner_change_row_keys_are_exact(self):
        owner = json.loads(self.owner)
        between, wire = owner['changes'][2:4]
        wire['extra'] = 0
        self.rejects_owner(blob(owner), 'OWNER.changes[3]', "missing [], unexpected ['extra']")
        del wire['extra']
        between['request'] = wire['request']
        self.rejects_owner(blob(owner), 'OWNER.changes[2]', "missing [], unexpected ['request']")
        del between['request']
        del wire['request']
        self.rejects_owner(blob(owner), 'OWNER.changes[3]', "missing ['request']")

    def test_missing_and_conflicting_anchors(self):
        del self.s['points']['337']
        self.rejects('points: missing')
        self.s = fixture(self.owner)
        self.s['points']['337']['before']['cells']['budget'] += 1
        self.rejects('points.337.before vs replay.cells.budget')

    def test_log_order_duplicate_and_noop(self):
        self.s['changes'][2], self.s['changes'][3] = self.s['changes'][3], self.s['changes'][2]
        self.rejects('out of order')
        self.s = fixture(self.owner)
        self.s['changes'].insert(3, deepcopy(self.s['changes'][2]))
        self.rejects('duplicate phase')
        self.s = fixture(self.owner)
        self.s['changes'].insert(2, dict(serial=303, observed=deepcopy(self.s['points']['301']['after'])))
        self.rejects('redundant change')

    def test_nonpoint_pointer_transition_is_independently_anchored(self):
        self.s['changes'][3]['serial'] = 306
        self.rejects('305.after.cells.fifo (OWNER.staging1)')
        self.s = fixture(self.owner)
        del self.s['changes'][3]
        self.rejects('305.after.cells.fifo (OWNER.staging1)')
        self.s = fixture(self.owner)
        self.s['changes'][3]['observed']['cells']['stats'] = 0x3e8610e0  # stats0 is not stats1
        self.rejects('305.after.cells.stats (OWNER.stats1)')

    def test_transient_ready_is_not_hidden_by_parked_terminal(self):
        earlier = deepcopy(self.s['changes'][3]['observed'])
        ready = deepcopy(earlier)
        ready['cells']['admission'] = 1
        self.s['changes'][4:4] = [dict(serial=306, observed=ready), dict(before_serial=307, observed=earlier)]
        self.rejects('changes[4].observed.cells.admission')

    def test_snapshot_domains(self):
        for field, bad in (('budget', 65536), ('budget', True), ('consumer', 128),
                           ('producer', 128), ('mode', 256)):
            with self.subTest(field=field, bad=bad):
                self.s = fixture(self.owner)
                self.s['terminal']['cells'][field] = bad
                self.rejects(f'terminal.cells.{field}')
        self.s = fixture(self.owner)
        self.s['points']['312']['after']['fifo']['owned'] = 0
        self.rejects('byte +8 bit 0')
        self.s = fixture(self.owner)
        f = self.s['points']['312']['after']['fifo']
        f['first'] = '02' + f['first'][2:]
        self.rejects('same image digest')
        self.s = fixture(self.owner)
        del self.s['terminal']['counters']['0xbc']
        self.rejects('terminal.counters: missing')

    def test_terminal_is_separate_but_owner_is_still_bound(self):
        self.s['terminal']['cells']['budget'] = 10
        t = self.verify()['stage']
        self.assertEqual(t['after_339_to_terminal'], {'cells': {'budget': [9, 10]}})
        self.assertEqual(t['changes'][-1]['at'], '338.after')
        self.s['terminal']['cells']['stats'] += 4
        self.rejects('terminal.cells.stats (OWNER.stats1)')

    def test_cold_substitution_and_false_park_write(self):
        h = json.loads(self.h6)
        alt = self.boot + b'\n'
        h['boot_sha256'] = hash_bytes(alt)
        with self.assertRaisesRegex(verifier.Rejection, r'READER_BOOT\.json\.sha256'):
            verifier.verify(blob(self.s), self.owner, alt, blob(h))
        h = json.loads(self.h6)
        h['access'][1][2] = 0x3e906104
        with self.assertRaisesRegex(verifier.Rejection, r'HART6\.access\[1\]\[2\]'):
            verifier.verify(blob(self.s), self.owner, self.boot, blob(h))

    def test_duplicate_json_key(self):
        stage = b'{"admission":0,' + blob(self.s)[1:]
        with self.assertRaisesRegex(verifier.Rejection, 'duplicate key'):
            verifier.verify(stage, self.owner, self.boot, self.h6)

    def test_wire_substitution_rejected(self):
        with self.assertRaisesRegex(verifier.Rejection, r'wire\.json\.sha256'):
            self.verify(wire=b'[]')

    def test_optional_original_wire(self):
        if self.wire is None:
            self.skipTest('no original wire file specified')
        self.assertEqual(self.verify(wire=self.wire)['pins']['checked_transcript_rows'], 339)
        with self.assertRaisesRegex(verifier.Rejection, r'wire\.json\.sha256'):
            self.verify(wire=self.wire + b'\n')


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ('owner', 'boot', 'hart6'):
        ap.add_argument(name)
    ap.add_argument('--wire')
    args = ap.parse_args()
    Tests.inputs = tuple(verifier.read_file(p) for p in (args.owner, args.boot, args.hart6)) + (
        verifier.read_file(args.wire) if args.wire else None,)
    unittest.main(argv=[__file__], verbosity=2)
