"""Structural negatives use invented bytes; only the opt-in test opens pinned CODE."""
import argparse
import os
from pathlib import Path
import tempfile
import unittest

import ledger as ld
import ledger_evidence as ev


def jal(pc, target, rd=1):
    d = (target-pc) & 0x1fffff
    n = (d >> 20) << 31 | (d >> 1 & 0x3ff) << 21 | (d >> 11 & 1) << 20 | (d >> 12 & 0xff) << 12
    return (n | rd << 7 | 0x6f).to_bytes(4, 'little')


def at(raw, pc, data):
    off = pc - ev.BASE
    raw[off:off+len(data)] = data


class StructuralTests(unittest.TestCase):
    def test_half_open_no_overlap_or_duplicate(self):
        a = ev.BASE
        self.assertEqual(ld.disjoint([(a+2, a+4), (a, a+2)]), [(a, a+2), (a+2, a+4)])
        for spans in ([(a, a+4), (a+2, a+6)], [(a, a+2), (a, a+2)], [(a, a)]):
            with self.subTest(spans=spans), self.assertRaises(ev.Refusal):
                ld.disjoint(spans)

    def test_raw_instruction_lengths_and_signed_target(self):
        a = ev.BASE
        # c.jal +2; 32-bit JAL -2; c.jalr a0
        image = ld.Image(bytes.fromhex('0920') + jal(a+2, a) + bytes.fromhex('0295'))
        self.assertEqual(ld.starts(image, a, a+8), {a, a+2, a+6})
        self.assertEqual(ld.exact_direct(image, a, a+2, a+2, 'c.jal').width, 2)
        self.assertEqual(ld.exact_direct(image, a+2, a, a+6).link_pc, a+6)
        self.assertEqual(ld.c_jalr_register(image, a+6), 10)
        with self.assertRaisesRegex(ev.Refusal, 'partial instruction'):
            ld.starts(image, a, a+4)
        with self.assertRaisesRegex(ev.Refusal, 'incorrect target, link'):
            ld.exact_direct(image, a+2, a, a+4)

    def test_auipc_tail_has_no_fresh_link(self):
        a = ev.BASE
        pair = (0x1000 | 6 << 7 | 0x17, 0xffc << 20 | 6 << 15 | 0x67)
        image = ld.Image(b''.join(w.to_bytes(4, 'little') for w in pair))
        t = ld.auipc_jalr(image, a, a+4)
        self.assertEqual((t.site, t.target, t.rd, t.link_pc), (a+4, a+0xffc, 0, None))

    def test_read_requires_whole_file_pin_and_strict_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'fixture.dat'
            path.write_bytes(b'text')
            self.assertEqual(ev.pinned(path, ev.sha(b'text')), b'text')
            path.write_bytes(b'text\0')
            with self.assertRaisesRegex(ev.Refusal, 'whole-file'):
                ev.pinned(path, ev.sha(b'text'))
        with self.assertRaisesRegex(ev.Refusal, 'duplicate JSON'):
            ev.parse_json(b'{"routes":[], "routes":[1]}')


class ChildTests(unittest.TestCase):
    def setUp(self):
        raw = bytearray(0x58000)
        for sites in ev.ROUTES.values():
            for pc, dst, _ in sites:
                at(raw, pc, jal(pc, dst))
        self.parent = ld.Image(bytes(raw))
        self.prod = ld.Image(bytes(len(raw)))
        self.spans = [ld.Span(name, lo, hi, 'original_raw', 'service', 'fixture', ref)
                      for name, lo, hi, ref in ev.SERVICE]
        self.edges = [ld.route(f'fixture-{pc:x}', ld.exact_direct(self.parent, pc, dst, link), 'fixture')
                      for sites in ev.ROUTES.values() for pc, dst, link in sites]

    def fixture(self, profile='publisher'):
        raw = bytearray(self.parent.blob)
        bodies, routes, qualifiers = [], [], []
        for role in ld.PROFILES[profile]:
            addr = ev.WINDOWS[role][0]
            text = bytes.fromhex('01458280')  # c.li a0, 0; c.jr ra (never executed)
            at(raw, addr, text)
            digest = ev.sha(text)
            bodies.append({'role': role, 'lo': addr, 'hi': addr+len(text), 'entry': addr, 'sha256': digest})
            qualifiers.append({'role': role, 'body_sha256': digest, 'result': 'pass',
                               'checks': ['band0', 'band1', 'abi-and-links', 'ordinary-only', ld.CPU_CHECKS[role]],
                               'trace_sha256': 'b'*64})
            for site, _, ret in ev.ROUTES[role]:
                at(raw, site, jal(site, addr))
                routes.append({'site': site, 'target': addr, 'return_pc': ret})
        manifest = {'schema': 'core2-service-child/v1', 'parent_code': self.parent.digest,
                    'child_code': ev.sha(raw), 'profile': profile, 'bodies': bodies, 'routes': routes}
        qual = {'schema': 'core2-service-cpu-qualification/v1', 'scope': 'isolated-ordinary-cpu',
                'physical': False, 'production_selected': False, 'parent_code': self.parent.digest,
                'child_code': ev.sha(raw), 'roles': qualifiers}
        return raw, manifest, qual

    def verify(self, raw, manifest, qual, **kwargs):
        return ld.child_overlay(self.parent, ld.Image(bytes(raw)), self.prod, self.spans, self.edges,
                                manifest, qual, **kwargs)

    @staticmethod
    def rebind(raw, manifest, qual):
        # Wrong-route negatives must survive stale-whole-file-digest rejection.
        manifest['child_code'] = qual['child_code'] = ev.sha(raw)

    def test_profiles_partition_caller_share_publisher_body(self):
        for profile in ld.PROFILES:
            with self.subTest(profile=profile):
                raw, manifest, qual = self.fixture(profile)
                out = self.verify(raw, manifest, qual)
                role_count, sites = len(manifest['bodies']), len(manifest['routes'])
                self.assertEqual(out['class_bytes_by_scope']['service'], {
                    'original_raw': 3044-4*sites, 'selected_detour': 4*sites, 'linked_replacement': 4*role_count})
                self.assertEqual(out['measured_union_bytes'], 3044+4*role_count)
                self.assertEqual(len(out['edges']), len(self.edges))
                for item in manifest['routes']:
                    edge, = [e for e in out['edges'] if e['site'] == item['site']]
                    self.assertEqual((edge['target'], edge['link_pc'], edge['exclusive_bytes']),
                                     (item['target'], item['return_pc'], 0))
                self.assertEqual(out['code_sha256'], ev.sha(raw))

    def test_overlapping_roles_and_reservation_refused(self):
        raw, manifest, qual = self.fixture('publisher+handoff')
        manifest['bodies'][1].update({k: v for k, v in manifest['bodies'][0].items() if k != 'role'})
        with self.assertRaisesRegex(ev.Refusal, 'overlap'):
            self.verify(raw, manifest, qual)
        raw, manifest, qual = self.fixture()
        lo = manifest['bodies'][0]['lo']
        with self.assertRaisesRegex(ev.Refusal, 'overlap'):
            self.verify(raw, manifest, qual, reserved=((lo, lo+2),))

    def test_correct_digest_wrong_encoded_route_or_register(self):
        for delta, rd in ((2, 1), (0, 0)):
            with self.subTest(delta=delta, rd=rd):
                raw, manifest, qual = self.fixture()
                pc, dst, _ = manifest['routes'][0].values()
                at(raw, pc, jal(pc, dst+delta, rd))
                self.rebind(raw, manifest, qual)
                with self.assertRaisesRegex(ev.Refusal, 'incorrect target, link'):
                    self.verify(raw, manifest, qual)

    def test_wrong_declared_link_duplicate_site_and_missing_site(self):
        for error in ('wrong-link', 'repeat', 'missing'):
            with self.subTest(error=error):
                raw, manifest, qual = self.fixture()
                if error == 'wrong-link':
                    manifest['routes'][0]['return_pc'] -= 2
                elif error == 'repeat':
                    manifest['routes'].append(manifest['routes'][0])
                else:
                    manifest['routes'].pop()
                with self.assertRaises(ev.Refusal):
                    self.verify(raw, manifest, qual)

    def test_rehashed_edits_outside_profile_are_refused(self):
        for pc in (ev.POP_CALL, ev.GATE_CALL, ev.START_CALL, ev.POP_LINKED, ev.WINDOWS['publisher'][1]-2):
            with self.subTest(pc=pc):
                raw, manifest, qual = self.fixture()
                raw[pc-ev.BASE] ^= 1
                self.rebind(raw, manifest, qual)
                with self.assertRaisesRegex(ev.Refusal, 'unexpected edit'):
                    self.verify(raw, manifest, qual)

    def test_parent_body_and_independent_qualification_binding(self):
        raw, manifest, qual = self.fixture()
        manifest['parent_code'] = ev.RETAIL
        with self.assertRaisesRegex(ev.Refusal, 'lineage'):
            self.verify(raw, manifest, qual)
        raw, manifest, qual = self.fixture('handoff')
        qual['roles'][0]['body_sha256'] = 'a'*64
        with self.assertRaisesRegex(ev.Refusal, 'qualification body'):
            self.verify(raw, manifest, qual)
        raw, manifest, qual = self.fixture()
        raw[manifest['bodies'][0]['lo']-ev.BASE] ^= 2
        self.rebind(raw, manifest, qual)
        with self.assertRaisesRegex(ev.Refusal, 'raw body hash'):
            self.verify(raw, manifest, qual)

    def test_no_contributing_edge_rows(self):
        with self.assertRaisesRegex(ev.Refusal, 'repeated callsite'):
            ld.render(self.parent, self.spans, self.edges + self.edges[:1])


@unittest.skipUnless('W23_PARENT' in os.environ, 'requires host-local pinned W22 CODE and catalogue receipt root')
class PinnedInputsTest(unittest.TestCase):
    def test_w22_bounds_and_observation_separation(self):
        args = argparse.Namespace(root=os.environ.get('W23_RECEIPTS_ROOT', '.'), w20_code=None,
                                  child_code=None, child_code_sha256=None, child_manifest=None,
                                  child_manifest_sha256=None, qualification=None, qualification_sha256=None)
        report = ld.make_report(args)
        w22 = report['w22']
        self.assertEqual(w22['code_sha256'], ev.W22)
        self.assertEqual(w22['class_bytes_by_scope'], {
            'service': {'original_raw': 3044},
            'cold_context': {'original_raw': 192, 'selected_detour': 8, 'linked_replacement': 1644}})
        self.assertEqual(w22['measured_union_bytes'], 4888)
        by_id = {e['id']: e for e in w22['edges']}
        self.assertEqual((by_id['runtime-pop']['target'], by_id['runtime-pop']['link_pc']), (ev.POP, ev.POP_RA))
        self.assertEqual((by_id['startup-pop']['target'], by_id['startup-pop']['link_pc']), (ev.POP_LINKED, ev.START_RA))
        self.assertEqual((by_id['gate-call']['target'], by_id['gate-call']['link_pc']), (ev.GATE, ev.GATE_RA))
        self.assertEqual({by_id[e]['counted_in'] for e in ('publish-batch', 'publish-remainder')}, {'runtime.host_rx'})
        self.assertFalse(report['cold_receipts']['child']['gate_return_observed'])
        self.assertFalse(report['cold_receipts']['child']['workers_released'])
        owned = [r for r in report['runtime_receipt_w22_only'] if r['case'] == 'owned']
        self.assertEqual({(r['stop_pc'], r['stop']) for r in owned}, {(0x8400f1ea, 'helper-entry')})

    def test_wrong_gate_receipt_rejected_even_with_same_pair_label(self):
        docs, _ = ev.load_receipts(os.environ.get('W23_RECEIPTS_ROOT', '.'))
        docs['s12']['views']['child']['gate'][-1]['pc'] = 0x8400f832
        with self.assertRaisesRegex(ev.Refusal, 'selected gate ingress'):
            ev.check_receipts(docs)


if __name__ == '__main__':
    unittest.main()
