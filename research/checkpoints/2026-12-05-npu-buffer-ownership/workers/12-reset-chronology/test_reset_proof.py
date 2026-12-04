"""Receipt tests; no emulator, image or board is used."""
from contextlib import redirect_stdout
from dataclasses import replace
from hashlib import sha256
import io
import json
import os
import unittest

import reset_proof as proof


NORMALIZED = '70ecf9bb93b688f5cc3aee1d3391b340b90f8d0a9bd4d170c26facb85d94a632'
ZERO_SHA = '0' * 64


def encode(doc):
    return (json.dumps(doc, indent=2, sort_keys=True) + '\n').encode('utf-8')


def sha(blob):
    return sha256(blob).hexdigest()


def mutate(doc, path, value):
    for part in path[:-1]:
        doc = doc[part]
    doc[path[-1]] = value


def fixture_for(w20):
    """Synthetic only: copy the W20 projection and put fabricated pop metadata beside it."""
    view = json.loads(w20.boot)['views']['startup']
    view['pre']['code']['sha256'] = proof.SYNTHETIC_CODE
    view['pre']['runtime_data']['sha256'] = proof.SYNTHETIC_RUNTIME
    capture = dict(
        schema='w22-reset-fixture/synthetic-v2', synthetic=True,
        w20_boot=sha(w20.boot), w20_pair=sha(w20.pair), child_view=view,
        child_view_sha256=sha(json.dumps(view, separators=(',', ':'), sort_keys=True).encode('ascii')),
        pop={
            'call': 0x84055c32, 'entry': 0x84057000, 'link': 0x84055c34,
            'counts': {'call': 2048, 'entry': 2048, 'return': 2048}, 'port_accesses': 6144,
            'first': [0, ['request', 76, 64], ['status', 76, None], ['release', 76, 0]],
            'last': [2047, ['request', 76, 64], ['status', 76, None], ['release', 76, 0]],
            'normalized': NORMALIZED, 'status_values': [], 'status_discarded': 2048,
            'port_pcs': {'request': [0x8405702e], 'status': [0x84057030], 'release': [0x8405708a]},
            'observer_writes': False, 'hardware_grant_observed': False,
        })
    return capture


def local_bundle(env):
    directory = os.environ.get(env)
    if not directory:
        raise unittest.SkipTest(f'{env} is not set; not substituting a generated receipt')
    return proof.Bundle.read(directory)


class NormalizationTests(unittest.TestCase):
    def test_reference_digest(self):
        self.assertEqual(proof.normalized_pop_sha256(), NORMALIZED)


class W20BackedFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.w20 = local_bundle('W20_PROOF_DIR')

    def test_original_w20_startup_used_as_parent(self):
        parent = proof.verify_w20(self.w20)
        self.assertEqual(parent['owner'], 'startup')
        self.assertEqual(parent['descriptor_event_count'], 8192)
        self.assertEqual([parent['getters'][i]['ra'] for i in (0, 2)], [0x8400b932, 0x8400bab8])
        self.assertEqual(parent['popped_ids_sha256'],
                         'cc76b029564c7257d6c27e130546ac40603f1e3ae5efc1106b2656294f599ec5')

    def test_synthetic_capture_is_only_a_fixture(self):
        result = proof.verify_synthetic(self.w20, encode(fixture_for(self.w20)))
        self.assertEqual(result['result'], 'synthetic-fixture-match')
        self.assertIs(result['synthetic'], True)
        self.assertEqual(result['pop_counts'], {'child': {'call': 2048, 'entry': 2048, 'return': 2048}})
        self.assertEqual(result['status']['child'], {'architectural_values': [], 'discarded_reads': 2048})
        self.assertIs(result['joint_instruction_trace'], False)

    def test_synthetic_mismatches_refused(self):
        cases = (
            (('synthetic',), False, 'synthetic.synthetic'),
            (('schema',), 'w22-buffer-cold/v1', 'synthetic.schema'),
            (('w20_pair',), ZERO_SHA, 'synthetic.w20_pair'),
            (('child_view_sha256',), ZERO_SHA, 'synthetic.child_view_sha256'),
            (('pop', 'entry'), 0x84056000, 'pop.entry'),
            (('pop', 'link'), 0x84055c36, 'pop.link'),
            (('pop', 'counts', 'return'), 2047, 'pop.counts.return'),
            (('pop', 'port_pcs', 'status', 0), 0x84004c44, 'pop.port_pcs.status'),
            (('pop', 'first', 2, 2), 65536, 'pop.first[2][2]'),
            (('pop', 'status_values'), [65536], 'pop.status_values'),
            (('pop', 'normalized'), ZERO_SHA, 'pop.normalized'),
        )
        for path, value, hint in cases:
            with self.subTest(path=path):
                fixture = fixture_for(self.w20)
                mutate(fixture, path, value)
                with self.assertRaises(proof.Refused) as cm:
                    proof.verify_synthetic(self.w20, encode(fixture))
                self.assertIn(hint, str(cm.exception))

    def test_w20_prior_is_not_parent_even_if_relabelled(self):
        boot = json.loads(self.w20.boot)
        boot['views']['startup'] = dict(boot['views']['prior'], owner='startup')
        bad = replace(self.w20, boot=encode(boot))
        with self.assertRaisesRegex(proof.Refused, r'W20\.BOOT\.views\.startup\.pre\.code'):
            proof.verify_synthetic(bad, encode(fixture_for(self.w20)))

    def test_duplicate_fixture_keys_are_not_last_one_wins(self):
        original = encode(fixture_for(self.w20))
        duplicate = b'{"synthetic": false,' + original[1:]
        with self.assertRaisesRegex(proof.Refused, 'duplicate key'):
            proof.verify_synthetic(self.w20, duplicate)


class W22ReceiptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.w20 = local_bundle('W20_PROOF_DIR')
        cls.w22 = local_bundle('W22_NEW_PROOF_DIR')

    def test_actual_env_bundle_cli(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = proof.main([])
        self.assertEqual(rc, 0)
        result = json.loads(out.getvalue())
        self.assertEqual(result['result'], 'published-w22-receipts-match')
        self.assertIs(result['synthetic'], False)
        self.assertEqual(result['normalized_pop_sha256'], NORMALIZED)
        self.assertEqual(result['pop_counts'], {
            k: {'call': 2048, 'entry': 2048, 'return': 2048} for k in ('parent', 'child')})
        self.assertEqual(result['status'], {
            'parent': {'architectural_values': [65536], 'discarded_reads': 0},
            'child': {'architectural_values': [], 'discarded_reads': 2048}})
        self.assertEqual((result['descriptor_effects'], result['ring_publications'],
                          result['closed_cpu_samples']), (8192, 2, 5))
        self.assertIs(result['hardware_grant_observed'], False)
        self.assertIs(result['physical'], False)
        self.assertIs(result['joint_instruction_trace'], False)

    def refuse_boot_edits(self, cases):
        for path, value, hint in cases:
            with self.subTest(path=path):
                boot = json.loads(self.w22.boot)
                mutate(boot, path, value)
                with self.assertRaises(proof.Refused) as cm:
                    proof.verify_w22(self.w20, replace(self.w22, boot=encode(boot)))
                self.assertIn(hint, str(cm.exception))

    def test_actual_pop_summary_negative_cases(self):
        self.refuse_boot_edits((
            (('pops', 'parent', 'entry'), 0x84057000, 'pops.parent.entry'),
            (('pops', 'parent', 'counts', 'entry'), 2047, 'pops.parent.counts.entry'),
            (('pops', 'parent', 'counts', 'return'), 2047, 'pops.parent.counts.return'),
            (('pops', 'parent', 'last', 2, 2), None, 'pops.parent.last[2][2]'),
            (('pops', 'child', 'counts', 'call'), 2049, 'pops.child.counts.call'),
            (('pops', 'child', 'counts', 'entry'), 2047, 'pops.child.counts.entry'),
            (('pops', 'child', 'counts', 'return'), 2047, 'pops.child.counts.return'),
            (('pops', 'child', 'link'), 0x84055c36, 'pops.child.link'),
            (('pops', 'child', 'first', 1, 1), 72, 'pops.child.first[1][1]'),
            (('pops', 'child', 'last', 0), 2046, 'pops.child.last[0]'),
            (('pops', 'child', 'first', 2, 2), 65536, 'pops.child.first[2][2]'),
            (('pops', 'child', 'status_values'), [65536], 'pops.child.status_values'),
            (('pops', 'child', 'status_discarded'), 2047, 'pops.child.status_discarded'),
            (('pops', 'child', 'port_pcs', 'status', 0), 0x8405702e, 'pops.child.port_pcs.status'),
            (('pops', 'child', 'port_accesses'), 6143, 'pops.child.port_accesses'),
            (('pops', 'child', 'normalized'), ZERO_SHA, 'pops.child.normalized'),
            (('pops', 'child', 'observer_writes'), True, 'pops.child.observer_writes'),
            (('pops', 'child', 'hardware_grant_observed'), True, 'pops.child.hardware_grant_observed'),
        ))

    def test_actual_view_fingerprint_negative_cases(self):
        self.refuse_boot_edits((
            (('pair',), ZERO_SHA, 'W22.BOOT.pair'),
            (('parent_boot',), ZERO_SHA, 'W22.BOOT.parent_boot'),
            (('views', 'parent', 'pre', 'code', 'sha256'), proof.TX7_CODE, 'views.parent.pre.code.sha256'),
            (('views', 'child', 'pre', 'runtime_data', 'sha256'), proof.W22_DATA, 'views.child.pre.runtime_data.sha256'),
            (('views', 'child', 'footprint', 'l2_sha256'), ZERO_SHA, 'footprint.l2_sha256'),
            (('views', 'child', 'footprint', 'id_table', 'entries'), 2048, 'footprint.id_table.entries'),
            (('views', 'child', 'popped_ids_sha256'), ZERO_SHA, 'popped_ids_sha256'),
            (('views', 'child', 'descriptor_events_sha256'), ZERO_SHA, 'descriptor_events_sha256'),
            (('views', 'child', 'descriptor_event_count'), 8191, 'descriptor_event_count'),
            (('views', 'child', 'publication', 2, 0), 1024, 'publication[2][0]'),
            (('views', 'child', 'getters', 0, 'decisions', 1, 'pc'), 0x84005204, 'getters[0].decisions[1].pc'),
            (('views', 'child', 'getters', 2, 'decisions', 1, 'caller_arg'), 0x84055c34, 'decisions[1].caller_arg'),
            (('views', 'child', 'source_calls', 4, 'ra'), 2214942278, 'source_calls[4].ra'),
            (('views', 'child', 'gate', 2, 'ra'), 0x84055c34, 'gate[2].ra'),
            (('views', 'child', 'closed_samples', 4, 'admission'), 1, 'closed_samples[4].admission'),
            (('views', 'child', 'closed_samples', 4, 'parked', 7), True, 'closed_samples[4].parked[7]'),
        ))

    def test_pair_pin_mutations_even_with_rebound_boot(self):
        for path, value, hint in (
                (('build', 'target'), 0x84056000, 'build.target'),
                (('build', 'site'), 0x84055c32, 'build.site'),
                (('build', 'return_pc'), 0x84055c36, 'build.return_pc'),
                (('build', 'parent_receipt'), ZERO_SHA, 'build.parent_receipt'),
                (('build', 'route_sha256'), ZERO_SHA, 'build.route_sha256'),
                (('build', 'elf'), proof.W20_ELF, 'build.elf'),
                (('build', 'body_sha256'), ZERO_SHA, 'build.body_sha256'),
                (('build', 'code'), proof.W20_CODE, 'build.code'),
                (('build', 'data'), proof.W20_DATA, 'build.data'),
                (('loader', 'rows', 'candidate', 'copied'), proof.W20_CODE, 'candidate.copied'),
                (('loader', 'rows', 'candidate', 'runtime_data'), proof.W22_DATA, 'candidate.runtime_data'),
                (('mixed', 'new-code-w20-data', 'published'), True, 'new-code-w20-data.published')):
            with self.subTest(path=path):
                pair = json.loads(self.w22.pair)
                mutate(pair, path, value)
                pair_bytes = encode(pair)
                boot = dict(json.loads(self.w22.boot), pair=sha(pair_bytes))
                with self.assertRaises(proof.Refused) as cm:
                    proof.verify_w22(self.w20, proof.Bundle(boot=encode(boot), pair=pair_bytes))
                self.assertIn(hint, str(cm.exception))

    def test_actual_reader_will_not_accept_synthetic_envelope(self):
        with self.assertRaises(proof.Refused):
            proof.verify_w22(self.w20, replace(self.w22, boot=encode(fixture_for(self.w20))))


if __name__ == '__main__':
    unittest.main()
