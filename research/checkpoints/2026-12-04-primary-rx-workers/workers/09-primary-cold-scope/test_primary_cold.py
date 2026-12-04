"""Pure tests by default. PRIMARY_COLD_ROOT opts into two real sandboxed replays."""
from copy import deepcopy
from hashlib import sha256
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import observe_primary_cold as stage_observer
import primary_cold_candidate as primary
from primary_cold_checks import (
    BOOT_FILE, CALL_POINTS, CALL_SHA, EARLY_POINTS, ENTRY, EVENT_ID, PAIR,
    POINTS, SCHEMA, SCOPE, bind_stage_boot, canonical, check_copy, check_pair,
    check_watched_memory, closed_counts, closed_samples, compare_cold_receipt,
    digest, jal_ra_target, pc_counts, require_zero_counts, watch_bytes,
)


def parked():
    return [dict(admission=0, parked=[1]*8) for _ in range(5)]


def stage_boot_fixture():
    # Metadata fixture only, not a real event log or a trusted checkpoint file.
    return dict(schema='rx-stage-raw-reset/v1', compared=EVENT_ID, **PAIR,
                publication=dict(via='stage_build.published', consumer=dict(PAIR)),
                events={'native_version': 1111}, stage=dict(primary_call_sha256=dict(CALL_SHA)),
                admission=0, parked_samples=parked(), stage_hits=dict(detour=0, linked_body=0),
                pre_load_symbol_observers_only=True, post_load_elf=False,
                forced_ready=False, forced_irq=False, physical=False)


def instruction_fixture():
    raw = {name: bytes.fromhex(word) for name, word in dict(
        call_e4e0='ef108015', call_e4ea='ef10e014',
        call_e500='efb07fef', call_e510='efb07fee', public_entry_a3f6='5d71',
    ).items()}
    early_pins = {hex(pc): digest(raw[name]) for name, (pc, _) in EARLY_POINTS.items()}
    code = bytearray(0x8400e514 - ENTRY)
    for name, (pc, size) in POINTS.items():
        code[pc-ENTRY:pc-ENTRY+size] = raw[name]
    return code, raw, early_pins


class HookCPU:
    """Synthetic dispatcher; no instruction executor or guest write API."""
    def __init__(self):
        self.hooks = {}

    def hook_add(self, kind, callback, *, user_data, begin, end):
        if kind != 1:
            raise AssertionError('not the fake code hook')
        handle = object()
        self.hooks[handle] = (callback, user_data, begin, end)
        return handle

    def hook_del(self, handle):
        del self.hooks[handle]

    def emit(self, pc, size):
        for callback, key, lo, hi in self.hooks.values():
            if lo <= pc <= hi:
                callback(self, pc, size, key)


class PCObserverTests(unittest.TestCase):
    def test_caller_encodings_and_watched_memory(self):
        code, raw, early_pins = instruction_fixture()
        cpu = SimpleNamespace(mem_read=lambda pc, n: code[pc-ENTRY:pc-ENTRY+n])
        with patch.dict(CALL_SHA, early_pins):  # Toy buffer, not pinned project CODE.
            self.assertEqual(watch_bytes(code, ENTRY), raw)
            check_watched_memory(cpu, raw)
            self.assertEqual(jal_ra_target(0x8400e4e0, raw['call_e4e0']), 0x8400f638)
            with self.assertRaisesRegex(ValueError, 'JAL ra'):
                jal_ra_target(0x8400e500, bytes.fromhex('6fb07fef'))  # rd=x0
            pc = 0x8400e500
            code[pc-ENTRY:pc-ENTRY+4] = raw['call_e510']  # Valid call, wrong target from e500.
            with self.assertRaisesRegex(ValueError, 'Watch bytes differ'):
                check_watched_memory(cpu, raw)
            with self.assertRaisesRegex(ValueError, 'Wrong public primary call'):
                watch_bytes(code, ENTRY)
            code[:4] = bytes.fromhex(primary.LINK['hook'])
            with self.assertRaisesRegex(ValueError, 'prologue'):
                watch_bytes(code, ENTRY)

    def test_hooks_are_exact_and_counts_are_independent(self):
        cpu = HookCPU()
        zeros = dict.fromkeys(POINTS, 0)
        with pc_counts(cpu, 1) as hits:
            for pc in (0x8400e4e2, 0x8400e502, 0x8400e512, ENTRY+2):
                cpu.emit(pc, 2)
            self.assertEqual(hits, zeros)
            cpu.emit(ENTRY, 2)  # Isolated entry, no caller PC.
            self.assertEqual(hits, {**zeros, 'public_entry_a3f6': 1})
            cpu.emit(0x8400e500, 4)
            cpu.emit(0x8400e510, 4)
            cpu.emit(0x8400e510, 4)
            self.assertEqual(hits, {**zeros, 'call_e500': 1, 'call_e510': 2, 'public_entry_a3f6': 1})
        self.assertFalse(cpu.hooks)
        with self.assertRaisesRegex(ValueError, 'Unexpected hook instruction'):
            with pc_counts(cpu, 1):
                cpu.emit(ENTRY, 4)
        self.assertFalse(cpu.hooks)
        with pc_counts(cpu, 1) as fresh:
            self.assertEqual(fresh, zeros)

    def test_range_hooks_cover_interior_and_stop_at_extent(self):
        cpu = HookCPU()
        points = {'detour': (0x100, 4)}
        ranges = {'linked_body': (0x200, 8)}
        with pc_counts(cpu, 1, points=points, ranges=ranges) as hits:
            for pc, size in ((0x100, 4), (0x102, 2), (0x1fe, 2), (0x200, 4), (0x206, 2), (0x208, 4)):
                cpu.emit(pc, size)
            self.assertEqual(hits, dict(detour=1, linked_body=2))
        with self.assertRaisesRegex(ValueError, 'Unexpected hook instruction'):
            with pc_counts(cpu, 1, points=points, ranges=ranges):
                cpu.emit(0x206, 4)  # Would straddle the end of the linked span.
        self.assertFalse(cpu.hooks)

    def test_cold_counts_must_agree_with_hart3_trace(self):
        zeros = dict.fromkeys(POINTS, 0)
        trace = {'not_taken': dict(primary0=[0x8400e4e0, 0], primary1=[0x8400e4ea, 0],
                                   before_stage0=[0x8400e500, 0], before_stage1=[0x8400e510, 0])}
        self.assertEqual(closed_counts(zeros, zeros, trace)['whole_native_boot'], zeros)
        with self.assertRaisesRegex(ValueError, 'Unexpected execution'):
            closed_counts({**zeros, 'public_entry_a3f6': 1}, zeros, trace)
        with self.assertRaisesRegex(ValueError, 'same-run gate trace'):
            nonzero = {**zeros, 'call_e510': 1}
            closed_counts(nonzero, nonzero, trace)


class BindingTests(unittest.TestCase):
    def test_pins_disallow_other_code_and_raw_or_mixed_data(self):
        check_pair(PAIR, PAIR['code'], PAIR['data_published'])
        for wrong in (PAIR['data_raw'], primary.PAIR['data_published'],
                      '5cae8ff9094845aba869bcd9ca505e8e8195c3e0f07abb57f4f0b708047a0a43'):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, 'runtime DATA'):
                check_pair(PAIR, PAIR['code'], wrong)
        with self.assertRaisesRegex(ValueError, 'pinned stage CODE'):
            check_pair(PAIR, primary.PAIR['code'], PAIR['data_published'])

    def test_copied_memory_must_match_payload_and_padding(self):
        def cpu(actual):
            return SimpleNamespace(mem_read=lambda base, size: actual[:size])

        self.assertEqual(check_copy(cpu(b'pub\xcc'), 0x100, 4, b'pub'),
                         dict(base=0x100, bytes=3, sha256=digest(b'pub')))
        for actual in (b'pUb\xcc', b'pub\x00', b'pub'):
            with self.subTest(actual=actual), self.assertRaisesRegex(ValueError, 'Inexact pre-reset copy'):
                check_copy(cpu(actual), 0x100, 4, b'pub')
        with self.assertRaisesRegex(ValueError, 'Invalid load extent'):
            check_copy(cpu(b'pub\xcc'), 0x100, 4, b'pub\xcc\xcc')

    def test_stage_boot_bytes_not_just_event_or_pair_ids(self):
        replay = stage_boot_fixture()
        saved = canonical(replay)
        bound = bind_stage_boot(saved, replay)
        self.assertEqual(bound, dict(sha256=sha256(saved).hexdigest(), schema=replay['schema'],
                                     compared_events_id=EVENT_ID))
        changed = deepcopy(replay)
        changed['events']['native_version'] += 1  # Unchanged CODE/DATA and 'compared' pins.
        for modified in (canonical(changed), saved + b'\n'):
            with self.assertRaisesRegex(ValueError, 'STAGE_BOOT.json bytes'):
                bind_stage_boot(modified, replay)
        new = {**replay, **primary.PAIR,
               'publication': dict(via='primary_build.published', consumer=primary.PAIR)}
        with self.assertRaisesRegex(ValueError, 'Wrong stage boot identity'):
            bind_stage_boot(canonical(new), new)

    def test_receipts_reject_mutated_stage_hash_isolated_and_cross_scope(self):
        baseline = stage_boot_fixture()
        stage = dict(schema=SCHEMA, scope=SCOPE, stage_boot=bind_stage_boot(canonical(baseline), baseline))
        new = dict(schema=primary.SCHEMA, scope=primary.SCOPE, checked_publication=primary.PAIR)
        isolated = {**stage, 'scope': 'isolated-primary-function'}
        tampered = {**stage, 'stage_boot': {**stage['stage_boot'], 'sha256': '0'*64}}
        compare_cold_receipt(canonical(stage), stage)
        primary.compare_candidate_receipt(canonical(new), new)
        for substitute in (isolated, baseline, new, tampered):
            with self.subTest(substitute=substitute['schema']), self.assertRaisesRegex(ValueError, 'Not this cold replay'):
                compare_cold_receipt(canonical(substitute), stage)
        with self.assertRaisesRegex(ValueError, 'Comparator is not a cold replay'):
            compare_cold_receipt(canonical(isolated), isolated)
        for substitute in (stage, baseline, isolated):
            with self.assertRaisesRegex(ValueError, 'Not this cold replay'):
                primary.compare_candidate_receipt(canonical(substitute), new)
            with self.assertRaisesRegex(ValueError, 'Comparator is not a cold replay'):
                primary.compare_candidate_receipt(canonical(substitute), substitute)

    def test_closed_samples_require_all_eight_harts_on_every_sample(self):
        closed_samples(parked())
        unparked, opened = parked(), parked()
        unparked[1]['parked'][7] = 0
        opened[2]['admission'] = 1
        for bad in (unparked, opened, parked()[:-1]):
            with self.assertRaisesRegex(ValueError, 'Parking/admission not stable'):
                closed_samples(bad)


class PrimaryCandidateTests(unittest.TestCase):
    def test_fresh_publication_binds_the_returned_bytes(self):
        views = ((b'selected CODE', b'selected live DATA'), (b'new CODE', b'new live DATA'))
        selected, candidate = [dict(code=digest(c), data_published=digest(d), data_raw=digest(b'raw '+d))
                               for c, d in views]

        def row(pins):
            return dict(code=pins['code'], copied=pins['code'], data=pins['data_raw'],
                        runtime_data=pins['data_published'], checked_pair=True, exposed=True,
                        published=True, result=0, requests=2, copies=2)

        proof = dict(build=dict(primary.LINK, code=candidate['code'], data=candidate['data_raw'],
                                parent_code=PAIR['code'], parent_data=PAIR['data_raw'],
                                stage_pair=primary.STAGE_PAIR_SHA, production_selected=False),
                     loader=dict(production_selected=False, rows=dict(parent=row(selected), candidate=row(candidate))),
                     hardware=False, installable=False)
        with patch.multiple(primary, SELECTED=selected, PAIR=candidate):  # Unit-sized byte fixtures.
            saved = canonical(proof)
            self.assertEqual(primary.bind_publication(saved, proof, views), views)
            for wrong in ((b'New CODE', b'new live DATA'), (b'new CODE', b'New live DATA'),
                          (b'new CODE', b'raw new live DATA'), (b'new CODE', views[0][1])):
                with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, 'CODE/runtime DATA'):
                    primary.bind_publication(saved, proof, (views[0], wrong))
            with self.assertRaisesRegex(ValueError, 'PRIMARY_PAIR.json bytes'):
                primary.bind_publication(canonical(stage_boot_fixture()), proof, views)
            rejected = deepcopy(proof)
            rejected['loader']['rows']['candidate']['checked_pair'] = False
            with self.assertRaisesRegex(ValueError, 'successful checked C-loader row'):
                primary.bind_publication(canonical(rejected), rejected, views)

    def test_copy_checks_returned_memory_before_reset(self):
        image = SimpleNamespace(CODE=0x100, CODE_LIMIT=4, SRAM=0x1000)
        code, data = b'cd', b'data'
        pins = dict(code=digest(code), data_published=digest(data))
        windows, flushed = {}, []
        damage = False

        def write(base, blob):
            windows[base] = blob + windows.get(base, b'')[len(blob):]

        def read(base, size):
            raw = windows[base][:size]
            return b'X' + raw[1:] if damage and base == image.SRAM else raw

        cpu = SimpleNamespace(mem_write=write, mem_read=read,
                              ctl_remove_cache=lambda a, b: flushed.append((a, b)))
        with patch.object(primary, 'PAIR', pins):
            result = primary.copy_publication(cpu, image, code, data)
            self.assertEqual(result['runtime_data'], dict(base=image.SRAM, bytes=4, sha256=digest(data)))
            self.assertEqual(windows[image.CODE], b'cd\xcc\xcc')
            self.assertEqual(flushed, [(0x100, 0x104)])
            damage = True
            with self.assertRaisesRegex(ValueError, 'Inexact pre-reset copy'):
                primary.copy_publication(cpu, image, code, data)

    def test_candidate_observers_bind_both_linked_bodies(self):
        code, _, early_pins = instruction_fixture()
        empty = b'\x01\x00' * (primary.LINK['body_bytes'] // 2)
        stage_body = b'\x01\x00' * 4
        layout = dict(site=0x8400e51e, entry=0x84054b00, body_bytes=len(stage_body), body_sha256=digest(stage_body))
        end = primary.LINK['entry'] + len(empty)
        code.extend(bytes(end-ENTRY-len(code)))
        for pc, blob in ((ENTRY, bytes.fromhex(primary.LINK['hook'])), (primary.LINK['entry'], empty),
                         (layout['site'], bytes.fromhex('6f60245e')), (layout['entry'], stage_body)):
            code[pc-ENTRY:pc-ENTRY+len(blob)] = blob
        with patch.dict(CALL_SHA, early_pins), patch.dict(primary.LINK, body_sha256=digest(empty)):
            watched = primary.code_watches(code, ENTRY, layout)
            self.assertEqual(set(watched), CALL_POINTS.keys() | {'public_entry_a3f6', 'primary_linked_body',
                                                                 'stage_detour', 'stage_linked_body'})
            self.assertEqual(len(watched['public_entry_a3f6'][1]), 4)
            self.assertEqual(watched['primary_linked_body'], (primary.LINK['entry'], empty))
            for pc, message in ((primary.LINK['entry'], 'primary linked body'), (layout['entry'], 'inherited stage')):
                code[pc-ENTRY] ^= 1
                with self.assertRaisesRegex(ValueError, message):
                    primary.code_watches(code, ENTRY, layout)
                code[pc-ENTRY] ^= 1
            zeros = dict.fromkeys(watched, 0)
            require_zero_counts(zeros, watched)
            for name in watched:
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'Unexpected execution'):
                    require_zero_counts({**zeros, name: 1}, watched)


@unittest.skipUnless(os.environ.get('PRIMARY_COLD_ROOT'), 'set PRIMARY_COLD_ROOT for real checked-loader/VM replays')
class CheckpointReplayTests(unittest.TestCase):
    def test_existing_stage_cold(self):
        root = Path(os.environ['PRIMARY_COLD_ROOT'])
        result = stage_observer.run(root)
        self.assertEqual(result['stage_boot']['sha256'], digest((root / BOOT_FILE).read_bytes()))
        self.assertEqual(result['checked_publication'], dict(via='stage_build.published', **PAIR))
        self.assertEqual(result['primary_pc_hits'], dict(whole_native_boot=dict.fromkeys(POINTS, 0),
                                                         hart3_worker=dict.fromkeys(POINTS, 0)))
        self.assertEqual(result['admission_and_park'], dict(admission=0, samples=parked()))
        self.assertEqual(result['stage_hits'], dict(detour=0, linked_body=0))

    def test_new_primary_cold(self):
        root = Path(os.environ['PRIMARY_COLD_ROOT'])
        result = primary.run(root)
        self.assertNotIn('stage_boot', result)
        self.assertEqual(result['primary_pair']['sha256'], digest((root / primary.PAIR_FILE).read_bytes()))
        self.assertEqual(result['checked_publication'], dict(via='primary_build.published', **primary.PAIR))
        self.assertEqual(result['pre_reset_copy']['code']['sha256'], primary.PAIR['code'])
        self.assertEqual(result['pre_reset_copy']['runtime_data']['sha256'], primary.PAIR['data_published'])
        names = CALL_POINTS.keys() | {'public_entry_a3f6', 'primary_linked_body'}
        self.assertEqual(result['primary_pc_hits']['whole_native_boot'], dict.fromkeys(names, 0))
        self.assertEqual(result['stage_hits'], dict(detour=0, linked_body=0))
        self.assertEqual(result['admission_and_park'], dict(admission=0, samples=parked()))
        self.assertIs(result['pre_load_symbol_observers_only'], True)
        for flag in ('forced_ready', 'forced_irq', 'post_load_elf', 'physical'):
            self.assertIs(result[flag], False)
        with self.assertRaisesRegex(ValueError, 'Not this cold replay'):
            primary.compare_candidate_receipt((root / BOOT_FILE).read_bytes(), result)


if __name__ == '__main__':
    unittest.main()
