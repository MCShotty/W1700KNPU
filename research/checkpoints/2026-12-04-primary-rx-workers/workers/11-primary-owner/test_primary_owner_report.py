"""Against the real s4/s3 files: python3 -B test_primary_owner_report.py OWNER_JSON STAGE_JSON."""
import argparse
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import io
from pathlib import Path
import unittest

import primary_owner_pins as pin
import primary_owner_report as report

PATHS = (
    'research/checkpoints/2026-12-04-rx-staging-ingress/OWNER.json',
    'research/checkpoints/2026-12-04-npu-stage-consumer/OWNER_STAGE.json',
)


class SelectedReceipts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.owner, cls.stage, cls.sha = report.load_receipts(*PATHS)
        cls.result = report.build_report(*PATHS)

    def pair(self):
        return deepcopy(self.owner), deepcopy(self.stage)

    def rejects(self, owner, stage, reason):
        # Bypass only the file gate so this tests the semantic rejection, not
        # just the predictable hash mismatch of any edited receipt.
        with self.assertRaisesRegex(report.EvidenceError, reason):
            report._from_receipts(owner, stage, self.sha['s4'])

    def test_real_boundaries_and_pins(self):
        r = self.result
        self.assertEqual(r['owner']['matched_replies'], 339)
        self.assertEqual(r['boundary']['constructor_replies'], [1, 301])
        self.assertEqual(r['boundary']['setup_continuation'], [302, 339])
        self.assertEqual(r['inputs']['s4']['sha256'], self.stage['owner_sha256'])
        self.assertEqual(r['inputs']['s3']['sha256'], pin.STAGE_SHA256)
        self.assertEqual(r['stage']['changes'], [
            {'before_serial': 10, 'cell_changes': {'budget': [0, 3]}},
            {'serial': 305, 'cell_changes': {'fifo': [0, 0x3e8a9670], 'stats': [0, 0x3e8614e0]}},
            {'serial': 338, 'cell_changes': {'mode': [0, 3], 'service': [0, 1]}},
        ])
        self.assertEqual(r['stage']['unchanged_point_replies'], [1, 301, 312, 314, 337, 339])
        self.assertEqual(r['stage']['fifo']['owned'], 0)
        self.assertEqual(r['stage']['terminal_cells']['start'], 0)
        self.assertEqual(r['stage']['terminal_cells']['feature'], 0)

    def test_actual_installations_and_request_selection(self):
        effects = {row['reply']: row for row in self.result['setup_effects']}
        self.assertEqual(set(effects), {304, 305, 312, 313, 314})
        expected = {
            304: {'primary0': ('0x3e902aa8', '0x3e8a6040'),
                  'stats0': ('0x3e901f04', '0x3e8610e0'),
                  'staging0': ('0x3e9045a0', '0x3e8a9070')},
            305: {'primary1': ('0x3e901f48', '0x3e8a7858'),
                  'stats1': ('0x3e901f18', '0x3e8614e0'),
                  'staging1': ('0x3e904594', '0x3e8a9670')},
            312: {'indication_regs': ('0x3e902a9c', '0x2000a040')},
            313: {'indication_ring': ('0x3e902aa0', '0x3e836040')},
            314: {'indication_ack': ('0x3e904610', '0x2000a050')},
        }
        for serial, cells in expected.items():
            with self.subTest(serial=serial):
                row = effects[serial]
                self.assertEqual((row['phase'], row['flags']), ('wire', 7))
                self.assertEqual({k: (v['cell'], v['after']) for k, v in row['firmware_cells'].items()}, cells)
        for serial, ident, selector in ((304, '0x12a', '0x10'), (305, '0x12b', '0x12')):
            fields = effects[serial]['request']['u32le_by_offset']
            self.assertEqual((fields['0x0'], fields['0x4'], fields['0x18'], fields['0x2c']),
                             ('0x3f', '0x1', ident, selector))

    def test_no_primary_runtime_byte_overlap(self):
        c = self.result['coverage']
        self.assertEqual(c['shared_setup_cells'], ['staging1', 'stats1'])
        self.assertEqual(c['fifo_reads'], [['0x3e8a9670', '0x3e8a9c70']])
        self.assertEqual(c['stats_reads'][0], ['0x3e861568', '0x3e86156c'])
        self.assertEqual(c['stats_reads'][-1], ['0x3e8615a0', '0x3e8615a4'])
        p0, p1 = c['primary_runtime']
        self.assertEqual(p0['ring'], ['0x3e8a6040', '0x3e8a7840'])
        self.assertEqual(p1['ring'], ['0x3e8a7858', '0x3e8a9058'])
        self.assertEqual(p0['index'], ['0x3e902cec', '0x3e902cee'])
        self.assertEqual(p1['index'], ['0x3e902aac', '0x3e902aae'])
        self.assertEqual(p1['stats_by_offset']['0x30'], ['0x3e861510', '0x3e861514'])
        self.assertTrue(all(x['intersects_stage_read_set'] is False for x in (p0, p1)))
        self.assertIn('unreturned', ' '.join(self.result['primary_not_measured']))

    def test_raw_pin_rejects_same_json_in_different_bytes(self):
        for path, source in zip(PATHS, ('s4', 's3')):
            with self.subTest(source=source):
                raw = Path(path).read_bytes() + b'\n'
                with self.assertRaisesRegex(report.EvidenceError, 'SHA-256 mismatch'):
                    report._pinned_json(raw, self.sha[source], source)

    def test_cli_refuses_swapped_receipts_without_a_report(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err), self.assertRaises(SystemExit) as fail:
            report.main(list(reversed(PATHS)))
        self.assertEqual(fail.exception.code, 2)
        self.assertEqual(out.getvalue(), '')
        self.assertIn('s4 OWNER.json SHA-256 mismatch', err.getvalue())

    def test_scope_mutations(self):
        for field in ('hardware', 'experimental'):
            with self.subTest(field=field):
                owner, stage = self.pair()
                stage[field] = True
                self.rejects(owner, stage, 'scope: selected')
        owner, stage = self.pair()
        owner['matched_replies'] = stage['matched_replies'] = 338
        self.rejects(owner, stage, 'scope: not all 339')
        owner, stage = self.pair()
        stage['layout']['primary_index'] = [0x3e902aac, 2]
        self.rejects(owner, stage, 'stage observation scope/layout')
        owner, stage = self.pair()
        words = stage['terminal']['counters']
        words['0x30'] = words.pop('0x88')  # Same number and values of words, wrong addresses.
        self.rejects(owner, stage, 'stage stats observation scope')

    def test_phase_mutations(self):
        owner, stage = self.pair()
        event = next(r for r in owner['changes'] if r.get('serial') == 304)
        event['serial'] = 301
        self.rejects(owner, stage, 'owner setup phase at #301')
        owner, stage = self.pair()
        event = stage['changes'][-1]
        event['before_serial'] = event.pop('serial')   # Still 338; no longer an in-callback delta.
        self.rejects(owner, stage, 'stage change phase/number')
        owner, stage = self.pair()
        stage['points']['339']['after']['cells']['start'] = 1
        self.rejects(owner, stage, 'stage sample at after #339')

    def test_owner_and_command_mutations(self):
        owner, stage = self.pair()
        stage['owner_sha256'] = owner['wire339']  # Valid hex, wrong hash domain.
        self.rejects(owner, stage, 'owner file link')
        owner, stage = self.pair()
        stage['wire_sha256'] = owner['wire339'] = 'a' * 64  # Agreement alone is not identity.
        self.rejects(owner, stage, 'owner wire transcript pin')
        owner, stage = self.pair()
        stage['source_lock'] = owner['pin']['lock'] = 'b' * 64
        self.rejects(owner, stage, 'owner source lock')
        owner, stage = self.pair()
        table = owner['wire_table_offsets']
        table['primary1'], table['staging1'] = table['staging1'], table['primary1']
        self.rejects(owner, stage, 'owner register mapping')
        owner, stage = self.pair()
        row = next(r for r in owner['changes'] if r.get('serial') == 304)
        raw = bytearray.fromhex(row['request'])
        raw[0x2c:0x30] = (0x12).to_bytes(4, 'little')
        row['request'] = raw.hex()
        self.rejects(owner, stage, 'owner request/reply discriminators')


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('owner_json')
    ap.add_argument('stage_json')
    args = ap.parse_args()
    PATHS = args.owner_json, args.stage_json
    unittest.main(argv=[__file__], verbosity=2)
