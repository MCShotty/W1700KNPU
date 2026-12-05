"""Synthetic receipt/byte join tests. No assembler, emulator, or firmware required."""
import json
from pathlib import Path
import tempfile
import unittest

import w24_evidence_join as j
from test_w24_caller_static import addi, branch, cli, jal, jalr, pair, word_bytes


def raw_json(doc):
    return (json.dumps(doc, sort_keys=True) + '\n').encode()


def ident(label):
    return j.sha(label.encode())


def place(code, pc, word, width=4):
    off = pc - j.BASE
    code[off:off + width] = word_bytes(word, width)


def row(data, runtime):
    return dict(data=data, runtime_data=runtime, checked_pair=True, copies=2,
                exposed=True, published=True, result=0)


def flags(completion):
    return dict(physical=False, irq_synthesized=False, modeled_callees=[],
                modeled_instruction_inputs={'mhartid': 2}, **{completion: False})


class Fixture:
    """Toy instructions at documented addresses, NOT a purported worker trace."""
    def __init__(self):
        n = j.BODY + 496 - j.BASE
        p = self.parent = bytearray(b'\x01\x00' * (n // 2))
        first = addi(2, 2, -112)
        place(p, j.PUBLIC, first)
        for i, site in enumerate(j.CALLER_LINKS):
            place(p, site - 6, cli(10, i), 2)
            place(p, site - 4, addi(11, 0, 128 + i))
            place(p, site, jal(site, j.PUBLIC))
        for site, role in j.WITNESSES['parent'].items():
            place(p, site, jal(site, j.HELPERS[role]))
        c = self.child = p.copy()
        place(c, j.PUBLIC, jal(j.PUBLIC, j.DISPATCH, 0))
        place(c, j.DISPATCH, addi(5, 0, 2))
        place(c, j.DISPATCH + 4, branch(j.DISPATCH + 4, j.DISPATCH + 12, 10, 5, 7))
        place(c, j.DISPATCH + 8, jal(j.DISPATCH + 8, j.BODY, 0))
        place(c, j.DISPATCH + 12, first)
        place(c, j.DISPATCH + 16, jal(j.DISPATCH + 16, j.PUBLIC + 4, 0))
        for site, role in j.WITNESSES['child'].items():
            upper, transfer = pair(site - 4, j.HELPERS[role])
            place(c, site - 4, upper)
            place(c, site, transfer)

        self.pdata, self.cdata = ident('parent data'), ident('child data')
        self.pram, self.cram = ident('parent ram'), ident('child ram')
        self.retail, self.publisher = ident('retail code'), ident('publisher code')
        self.source = ident('shared source')
        self.docs = {
            'full_pair': dict(build=dict(data=self.pdata, parent=ident('publisher pair'), parent_code=self.publisher),
                              loader=dict(production_selected=False, rows={'candidate': row(self.pdata, self.pram)})),
            'pair': dict(build=dict(data=self.cdata, parent_data=self.pdata, source_selectors=[0, 1],
                                    externals=dict(j.EXTERNALS), fallback='original first instruction then native +4',
                                    worker_source=self.source, elf=ident('child ELF'), manifest=ident('manifest'),
                                    caller_links={hex(k): hex(v) for k, v in j.CALLER_LINKS.items()}),
                         loader=dict(production_selected=False, rows={r: row(self.cdata, self.cram)
                                                                     for r in ('candidate', 'repeated')}),
                         physical=False, production_selected=False),
            'linked': dict(physical=False),
            'outer': dict(active_outer='native', linked_into_candidate=False, parent=self.retail,
                          build=dict(elf_sha256=ident('standalone ELF'), text_sha256=ident('standalone text'),
                                     sources={'routine.c': self.source}, vma='0x85280000',
                                     text_bytes=522, function_bytes=522),
                          cases={'standalone': dict(events=1, ordered=ident('standalone events'), returned=1)},
                          **flags('engine_retirement_observed')),
            'service': dict(entry='normal RV32 caller to original public address',
                            cases={'progress': self.scene(False), 'empty': self.scene(True)},
                            **flags('engine_completion_observed')),
        }
        self.seal()

    def scene(self, empty):
        calls, profiles = {}, {}
        for side, witnesses in j.WITNESSES.items():
            calls[side] = [[role, site, j.HELPERS[role], site + 4] for site, role in witnesses.items()
                           if (role == 'empty-delay') == empty]
            profiles[side] = {r[0]: {'2': 8, '4': 4} for r in calls[side]}
            profiles[side].update(caller={'2': 0, '4': 2}, outer={'2': 11, '4': 12})
            if side == 'child':
                profiles[side]['selector'] = {'2': 0, '4': 4}
        return dict(ring=int(empty), budget=8, calls=calls, profile=profiles,
                    entries=dict(parent=[j.PUBLIC], child=[j.PUBLIC, j.DISPATCH, j.BODY]),
                    empty_delay_stores=150 if empty else 0, event_count=16,
                    ordered=ident(f'events {empty}'), returned=int(not empty))

    def cold(self, w24, cohorts):
        sites = dict(j.STARTUP_SITES, **j.CLOSED_SITES)
        if w24:
            sites.update(j.W24_SITES)
        return dict(schema='w24-outer-cold/v1' if w24 else 'w23-band-cold/v1',
                    scope='two-loader-resets/normal-cold/no-service-injection' if w24 else
                    'three-loader-resets/closed-worker/normal-cpu-only', physical=False,
                    forced_ready=False, observer_writes=False, sites=sites,
                    cohorts={role: dict(pre=dict(code=dict(base=j.BASE, bytes=len(self.parent), sha256=code),
                                                 runtime_data=dict(sha256=ram)),
                                        first_site_per_hart=[[2, k, v] for k, v in j.STARTUP_SITES.items()],
                                        observed_sites={k: int(k in j.STARTUP_SITES) for k in sites},
                                        parked_samples=[dict(admission=0, parked=[1] * 8)])
                             for role, (code, ram) in cohorts.items()})

    @staticmethod
    def section(code, pc, size):
        return dict(pc=pc, bytes=size, sha256=j.sha(bytes(code[pc-j.BASE:pc-j.BASE+size])))

    def seal(self):
        """Rehash downstream identities, allowing structural-negative tests."""
        p, c = j.sha(self.parent), j.sha(self.child)
        d = self.docs
        full, w24, linked = d['full_pair'], d['pair'], d['linked']
        full['build'].update(code=p, sections={
            '.forward_text': self.section(self.parent, j.FORWARD, 514),
            '.forward_constants': self.section(self.parent, j.FORWARD + 516, 56),
            '.forward_call': self.section(self.parent, 0x84009EB6, 4),
        })
        full['loader']['rows']['candidate'].update(code=p, copied=p)
        b = w24['build']
        b.update(code=c, parent_code=p, parent=j.sha(raw_json(full)), sections={
            name: self.section(self.child, pc, size) for name, (_, pc, size) in j.SECTION_PLAN.items()
        })
        for r in w24['loader']['rows'].values():
            r.update(code=c, copied=c)
        key = j.sha(raw_json(w24))
        linked.update(pair=key, elf=b['elf'], manifest=b['manifest'], ghidra={
            sym: dict(pc=pc, bytes=size, section_sha=b['sections'][name]['sha256'],
                      assembly=ident('asm ' + sym), pseudocode=ident('pseudo ' + sym),
                      evidence_id='ev_' + ident('evidence ' + sym))
            for name, (sym, pc, size) in j.SECTION_PLAN.items()})
        d['service'].update(pair=key, parent=p, child=c)
        old = d['w23_boot'] = self.cold(False, dict(full=(p, self.pram),
                             publisher=(self.publisher, ident('publisher ram')), retail=(self.retail, ident('retail ram'))))
        old.update(full_pair=b['parent'], publisher_pair=full['build']['parent'])
        boot = d['boot'] = self.cold(True, dict(parent=(p, self.pram), child=(c, self.cram)))
        boot.update(pair=key, previous=j.sha(raw_json(old)))
        self.pins = {k: j.sha(raw_json(d[k])) for k in j.ANCHORS}

    def inputs(self):
        return j._load({k: raw_json(v) for k, v in self.docs.items()}, bytes(self.parent), bytes(self.child))

    def join(self):
        return j._join(self.inputs(), self.pins)


class EvidenceJoinTest(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()

    def test_join_keeps_static_cold_standalone_and_callable_distinct(self):
        r = self.f.join()
        edges = r['caller_coverage']['edges']
        self.assertEqual([(e['pc'], e['target'], e['link']) for e in edges], [
            (0x8400ED8E, 0x84009DA4, 0x8400ED92), (0x8400EDD8, 0x84009DA4, 0x8400EDDC)])
        self.assertEqual([(e['arguments']['a0']['value'], e['arguments']['a1']['value']) for e in edges],
                         [(0, 128), (1, 129)])
        self.assertIsNone(r['cold_coverage']['worker_callsite_counts'])
        self.assertFalse(r['cold_coverage']['worker_public_edges_observed'])
        self.assertFalse(r['standalone_coverage']['linked_into_candidate'])
        self.assertFalse(r['natural_selection_observed'])
        selected = r['selected_integrated_coverage']
        self.assertEqual(selected['routes']['child'], [j.PUBLIC, j.DISPATCH, j.BODY])
        self.assertIsNotNone(selected['wrapper']['static_guard'])
        self.assertEqual({(h['helper'], h['target']) for h in selected['helpers']['child']}, set(j.HELPERS.items()))
        self.assertTrue(all(h['materializer']['pc'] == h['pc'] - 4 for h in selected['helpers']['child']))

    def test_matching_abi_tuple_does_not_establish_worker_coverage(self):
        self.f.docs['service']['cases']['progress']['budget'] = 128
        report = self.f.join()
        first, second = report['caller_coverage']['edges']
        self.assertEqual(first['same_abi_service_cases'], ['progress'])
        self.assertEqual(second['same_abi_service_cases'], [])
        self.assertFalse(report['worker_to_public_runtime_coverage'])
        self.assertFalse(report['natural_selection_observed'])

    def test_swapped_raw_parent_child_refused(self):
        inputs = self.f.inputs()
        inputs['child_code'], inputs['parent_code'] = inputs['parent_code'], inputs['child_code']
        with self.assertRaisesRegex(j.EvidenceError, 'raw code hashes'):
            j._join(inputs, self.f.pins)

    def test_relabelled_cold_roles_refused(self):
        c = self.f.docs['boot']['cohorts']
        c['parent'], c['child'] = c['child'], c['parent']
        with self.assertRaisesRegex(j.EvidenceError, 'cohort label'):
            self.f.join()

    def test_cold_public_entry_not_silently_discarded(self):
        self.f.docs['boot']['cohorts']['child']['observed_sites']['rx_service'] = 1
        with self.assertRaisesRegex(j.EvidenceError, 'no proof of service nonentry'):
            self.f.join()

    def test_standalone_receipt_cannot_replace_service(self):
        self.f.docs['service'] = self.f.docs['outer']
        with self.assertRaises(j.EvidenceError):
            self.f.join()

    def test_linked_cannot_be_swapped_by_section_hash(self):
        d = self.f.docs['linked']['ghidra']
        d['w24_public_rx']['section_sha'] = d['w24_dispatch']['section_sha']
        with self.assertRaisesRegex(j.EvidenceError, 'LINKED/w24_public_rx'):
            self.f.join()

    def test_cannot_use_edit_to_decoded_json_instead_of_exact_bytes(self):
        inputs = self.f.inputs()
        inputs['boot']['physical'] = True
        with self.assertRaisesRegex(j.EvidenceError, 'decoded JSON does not match'):
            j._join(inputs, self.f.pins)

    def test_redigested_worker_guess_refused(self):
        for image in (self.f.parent, self.f.child):
            place(image, 0x8400EDD8, jalr(1, 6, 0))
        self.f.seal()
        with self.assertRaisesRegex(j.EvidenceError, 'exactly the two documented'):
            self.f.join()

    def test_redigested_third_public_edge_refused(self):
        pc = j.WORKER + 4
        for image in (self.f.parent, self.f.child):
            place(image, pc, jal(pc, j.PUBLIC, 0))
        self.f.seal()
        with self.assertRaisesRegex(j.EvidenceError, 'exactly the two documented'):
            self.f.join()

    def test_untouched_entire_worker_not_just_link_words(self):
        place(self.f.child, j.WORKER, cli(8, 7), 2)
        self.f.seal()
        with self.assertRaisesRegex(j.EvidenceError, 'worker caller window was changed'):
            self.f.join()

    def test_redigested_service_indirect_guess_refused(self):
        pc = 0x84058902
        place(self.f.child, pc, jalr(1, 6, 0))  # preceding AUIPC writes x1, not x6
        self.f.seal()
        with self.assertRaisesRegex(j.EvidenceError, r'child/forward: no proven'):
            self.f.join()

    def test_wrong_link_even_with_correct_helper_target_refused(self):
        rows = self.f.docs['service']['cases']['progress']['calls']['child']
        next(row for row in rows if row[0] == 'forward')[3] += 4
        with self.assertRaisesRegex(j.EvidenceError, 'child/forward: no proven'):
            self.f.join()

    def test_redigested_public_splice_that_overwrites_ra_refused(self):
        place(self.f.child, j.PUBLIC, jal(j.PUBLIC, j.DISPATCH, 1))
        self.f.seal()
        with self.assertRaisesRegex(j.EvidenceError, 'public veneer'):
            self.f.join()

    def test_case_cannot_skip_wrapper_even_with_same_body_hash(self):
        self.f.docs['service']['cases']['progress']['entries']['child'] = [j.PUBLIC, j.BODY]
        with self.assertRaisesRegex(j.EvidenceError, 'wrong ordinary entry routes'):
            self.f.join()


class InputReaderTest(unittest.TestCase):
    def test_environment_directories_and_raw_files(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            old, here = root / 'old', root / j.W24_DIR
            old.mkdir()
            here.mkdir(parents=True)
            for k, name in j.NAMES.items():
                directory = here if k in ('pair', 'boot', 'service', 'linked') else old
                (directory / name).write_bytes(raw_json({'receipt': k}))
            (root / 'p.raw').write_bytes(b'\x11\x00\xab')
            (root / 'c.raw').write_bytes(b'\xaa\x00\x01')
            env = dict(W24_ROOT=td, W23_HERE='old', W24_PARENT_CODE='p.raw', W24_CHILD_CODE='c.raw')
            loaded = j.actual_inputs(environ=env)
            self.assertEqual({k: loaded[k] for k in j.NAMES}, {k: {'receipt': k} for k in j.NAMES})
            self.assertEqual((loaded['parent_code'], loaded['child_code']), (b'\x11\x00\xab', b'\xaa\x00\x01'))
            self.assertEqual(loaded['receipt_bytes']['pair'], raw_json({'receipt': 'pair'}))
            self.assertEqual(loaded['paths']['w23_boot'], str(old / 'BOOT.json'))

    def test_missing_local_binary_path_fails_explicitly(self):
        with self.assertRaisesRegex(j.EvidenceError, 'W24_PARENT_CODE'):
            j.actual_inputs(environ={})

    def test_duplicate_json_rejected(self):
        with self.assertRaisesRegex(j.EvidenceError, 'duplicate JSON key'):
            j._json('pair', b'{"build": {}, "build": {}}')


if __name__ == '__main__':
    unittest.main()
