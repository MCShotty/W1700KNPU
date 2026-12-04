"""W23 decoder unit tests and required, receipt-pinned host integration tests."""
from dataclasses import replace
from io import BytesIO
import json
import os
import struct
import unittest
from unittest.mock import patch

import w23_verify as v


NATIVE_VECTORS = (
    (0x84009eb6, 'ef504033', 0x8400f1ea, 0x84009eba),
    (0x84009f58, 'ef50c025', 0x8400f1b4, 0x84009f5c),
    (0x84009f9e, 'ef506021', 0x8400f1b4, 0x84009fa2),
    (0x84009e74, 'efa03fda', 0x84004c16, 0x84009e78),
)


def flipped(data, offset, mask=1):
    return data[:offset] + bytes([data[offset] ^ mask]) + data[offset + 1:]


class TestRV32(unittest.TestCase):
    def test_real_word_vectors(self):
        for pc, word, target, link in NATIVE_VECTORS:
            with self.subTest(pc=hex(pc)):
                self.assertEqual(v.decode_jal(bytes.fromhex(word), pc), v.Call(1, target, link))

    def test_synthetic_bit_placement_signed_offset_and_wrap(self):
        # Only ISA unit vectors, not candidate images or ELFs.
        self.assertEqual(v.decode_jal(bytes.fromhex('ef001000'), 0x1002), v.Call(1, 0x1802, 0x1006))
        self.assertEqual(v.decode_jal(bytes.fromhex('eff0ffff'), 0x1002), v.Call(1, 0x1000, 0x1006))
        self.assertEqual(v.decode_jal(bytes.fromhex('ef002000'), 0xfffffffe), v.Call(1, 0, 2))
        self.assertEqual(v.decode_jal(bytes.fromhex('6f002000'), 0x1000), v.Call(0, 0x1002, 0x1004))

    def test_reject_other_lengths_and_opcodes(self):
        for word, pc in (('829c', 0x1000), ('67800000', 0x1000), ('ef504033', 0x1001)):
            with self.subTest(word=word, pc=pc), self.assertRaises(v.VerificationError):
                v.decode_jal(bytes.fromhex(word), pc)

    def test_no_missing_input_or_implicit_pin(self):
        with patch.dict(os.environ, {}, clear=True), self.assertRaisesRegex(v.VerificationError, 'W23_FULL_ELF'):
            v.local_input('W23_FULL_ELF')
        with self.assertRaisesRegex(v.VerificationError, 'explicit'):
            v.Pins(None, '0' * 64, '0' * 64)


class TestHostPairs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Deliberately no skip, test-image construction, or fallback to another role.
        cls.root = v.local_input('W23_PARENT')
        cls.raw = v.local_input('W23_PARENT_DATA')
        cls.tx7 = v.local_input('W23_TX7')
        cls.manifest = v.local_input('W23_MANIFEST')
        cls.pub = v.local_candidate('W23_CHILD', v.PUBLICATION_RECEIPT)
        cls.full = v.local_candidate('W23_FULL', v.FULL_RECEIPT)
        cls.slot = v.descriptor_slot(cls.raw)

    def verify(self, mode, candidate, **kw):
        args = dict(parent_code=self.root, parent_data=self.raw, tx7_code=self.tx7, manifest=self.manifest)
        if mode == 'full':
            args['publication'] = self.pub
        args.update(kw)
        return v.verify_candidate(mode, candidate=candidate, **args)

    def redigested(self, source, *, code=None, data=None, elf=None):
        """For negative controls only: let structure fail after the outer hash checks."""
        code = source.code if code is None else code
        elf = source.elf if elf is None else elf
        sha = v.digest(code)
        if data is None:
            data = self.raw[:self.slot] + bytes.fromhex(sha) + self.raw[self.slot + 32:]
        return v.Candidate(code, data, elf, v.Pins(sha, v.digest(data), v.digest(elf)))

    def assert_raw_data(self, before, after, child_sha):
        n = self.slot
        self.assertEqual(len(before), len(after))
        self.assertEqual(after[:n], before[:n])
        self.assertEqual(after[n + 32:], before[n + 32:])
        self.assertEqual(after[n:n + 32].hex(), child_sha)

    def test_genuine_independent_w22_and_tx7_baselines(self):
        got = v.verify_baselines(self.root, self.tx7)
        for code, key in ((self.root, 'w22_calls'), (self.tx7, 'tx7_calls')):
            rows = got[key]
            self.assertEqual(len(rows), 4)
            for row, (pc, word, target, link) in zip(rows, NATIVE_VECTORS):
                self.assertEqual(v.region(code, pc, pc + 4).hex(), word)
                self.assertEqual((row['pc'], row['size'], row['rd'], row['target'], row['link']),
                                 (pc, 4, 1, target, link))
        self.assertEqual(got['w22_code'], v.W22_CODE_SHA)
        self.assertEqual(got['tx7_code'], v.TX7_CODE_SHA)
        self.assertNotEqual(got['w22_code'], got['tx7_code'])
        self.assertEqual((got['w22_startup']['target'], got['w22_startup']['link']), (0x84057000, 0x84055c34))
        self.assertEqual((got['tx7_startup']['target'], got['tx7_startup']['link']), (0x84004c16, 0x8400a0e4))
        self.assertEqual(got['original_pop']['return_pcs'], [0x84004cb2, 0x84004cca])
        checks = got['selected_core2_gate_hooks']
        self.assertEqual([(r['start'], r['target']) for r in checks], [(0x8400ec7e,0x84045744),(0x8400ecc2,0x84045878),(0x8400ece6,0x840459a4)])
        for r in checks + [got['selected_startup_gate']]:
            self.assertEqual(v.region(self.root, r['start'], r['end']), v.region(self.tx7, r['start'], r['end']))

    def test_genuine_publication_pair(self):
        report = self.verify('publication', self.pub)
        self.assertFalse(report['production_selected'])
        self.assertFalse(report['physical'])
        self.assertEqual(report['mode'], 'publication')
        self.assertEqual(report['changed_call_sites'], [0x84009f58, 0x84009f9e])
        self.assertEqual(report['new_windows'], [(0x84057200, 0x84057400)])
        self.assertEqual(report['edits'], [(0x84009f58, 0x84009f5c), (0x84009f9e, 0x84009fa2),
                                           (0x84057200, 0x84057230)])
        stage, = report['stages']
        self.assertEqual(stage['parent_code'], v.W22_CODE_SHA)
        self.assertEqual(stage['parent_data'], v.W22_DATA_SHA)
        self.assertEqual([row['target'] for row in stage['calls']], [0x8400f1ea, 0x84057200, 0x84057200, 0x84004c16])
        self.assertEqual([row['link'] for row in stage['calls']], [0x84009eba, 0x84009f5c, 0x84009fa2, 0x84009e78])
        stationary = [(s['name'], s['start'], s['end']) for s in stage['sections'] if s['role'] == 'stationary']
        self.assertEqual(stationary, [('.band_record', 0x8400f386, 0x8400f3e4), ('.band_special', 0x8400f508, 0x8400f510)])
        for _, lo, hi in stationary:
            self.assertEqual(v.region(self.root, lo, hi), v.region(self.pub.code, lo, hi))
        self.assert_raw_data(self.raw, self.pub.data, v.PUBLICATION_RECEIPT.code)

    def test_genuine_full_pair_with_direct_publication_predecessor(self):
        report = self.verify('full', self.full)
        self.assertEqual(report['mode'], 'full')
        self.assertFalse(report['production_selected'])
        self.assertFalse(report['physical'])
        self.assertEqual(report['changed_call_sites'], [0x84009eb6, 0x84009f58, 0x84009f9e])
        self.assertEqual(report['new_windows'], [(0x84057200, 0x84057400), (0x84057400, 0x84058000)])
        first, second = report['stages']
        self.assertEqual((first['stage'], second['stage']), ('publication', 'full'))
        self.assertEqual(first['changed_call_sites'], [0x84009f58, 0x84009f9e])
        self.assertEqual(second['changed_call_sites'], [0x84009eb6])
        self.assertEqual((second['parent_code'], second['parent_data']), (self.pub.pins.code, self.pub.pins.data))
        self.assertEqual([row['target'] for row in second['calls']], [0x84057400, 0x84057200, 0x84057200, 0x84004c16])
        self.assertEqual([row['link'] for row in second['calls']], [0x84009eba, 0x84009f5c, 0x84009fa2, 0x84009e78])
        self.assertEqual([(s['name'], s['start'], s['end']) for s in second['sections']],
                         [('.forward_call', 0x84009eb6, 0x84009eba), ('.forward_text', 0x84057400, 0x84057602),
                          ('.forward_constants', 0x84057604, 0x8405763c)])
        self.assertIn((0x84057604, 0x8405763c), report['edits'])
        self.assertNotIn((0x84057602, 0x84057604), report['edits'])
        self.assertTrue(any(r['start'] == 0x84057602 and r['end'] == 0x84057604 for r in report['unchanged_from_w22']))
        self.assert_raw_data(self.pub.data, self.full.data, v.FULL_RECEIPT.code)
        self.assert_raw_data(self.raw, self.full.data, v.FULL_RECEIPT.code)

    def test_wrong_parent_modes_or_explicit_pins_fail_closed(self):
        for kw, error in ((dict(parent_code=flipped(self.root, len(self.root) - 1)), 'W22 parent CODE'),
                          (dict(tx7_code=self.root), 'TX7 production reference CODE'),
                          (dict(parent_data=self.pub.data), 'W22 parent raw DATA')):
            with self.subTest(error=error), self.assertRaisesRegex(v.VerificationError, error):
                self.verify('publication', self.pub, **kw)
        for mode, candidate, kw in (('publication', self.full, {}), ('full', self.pub, {}),
                                     ('full', self.full, dict(publication=None)),
                                     ('full', self.full, dict(publication=self.full)),
                                     ('publication', self.pub, dict(publication=self.pub))):
            with self.subTest(mode=mode, kw=tuple(kw)), self.assertRaises(v.VerificationError):
                self.verify(mode, candidate, **kw)
        with self.assertRaisesRegex(v.VerificationError, 'explicit candidate pins'):
            self.verify('publication', replace(self.pub, pins=None))
        for field in ('code', 'data', 'elf'):
            bad = replace(self.pub, pins=replace(self.pub.pins, **{field: '0' * 64}))
            with self.subTest(field=field), self.assertRaisesRegex(v.VerificationError, 'whole-file SHA-256 mismatch'):
                self.verify('publication', bad)

    def test_publication_redigested_protected_sites_and_outside_elf_spans(self):
        # s8's two FENCE IORW,IORW instructions with the C.SW between them.
        fence_pair = bytes.fromhex('0f00f00f1cc00f00f00f')
        at = self.root.find(fence_pair)
        self.assertGreaterEqual(at, 0, 'missing selected RX-publish fence/store sequence in pinned W22')
        protected = [0x84004c16, 0x84009e74, 0x84009eb6, 0x8400e37a, *v.CORE2_GATES,
                     v.BASE + at, 0x84009eaa, 0x8400f1b4, 0x8400f1ea, 0x8400f386, 0x8400f508,
                     0x84005200, 0x84055bf2, 0x84055c32, 0x84056000, 0x84057000,
                     0x84057230, 0x84057400, v.BASE + len(self.root) - 1]
        edited = [0x84009f58, 0x84009f9e, 0x84057200]
        for addr in sorted(set(protected + edited)):
            code = flipped(self.pub.code, addr - v.BASE)
            with self.subTest(pc=hex(addr)), self.assertRaises(v.VerificationError):
                self.verify('publication', self.redigested(self.pub, code=code))
        wrong_rd = flipped(self.pub.code, 0x84009f58 - v.BASE, 0x80)
        with self.assertRaisesRegex(v.VerificationError, 'wrong JAL ra target/link'):
            self.verify('publication', self.redigested(self.pub, code=wrong_rd))

    def test_full_redigested_edits_and_gaps(self):
        for addr in (0x84009eb6, 0x84009f58, 0x84009f9e, 0x84004cca, 0x8400ece6, 0x8400f3e0, 0x8400f508,
                     0x84057200, 0x84057230, 0x84057400, 0x84057602, 0x84057604, 0x8405763c, 0x84057fff):
            bad = self.redigested(self.full, code=flipped(self.full.code, addr - v.BASE))
            with self.subTest(pc=hex(addr)), self.assertRaises(v.VerificationError):
                self.verify('full', bad)
        gap = self.redigested(self.full, code=flipped(self.full.code, 0x84057602 - v.BASE))
        with self.assertRaisesRegex(v.VerificationError, r'unexpected CODE change in \[0x84057602, 0x84057604\)'):
            self.verify('full', gap)

    def test_raw_data_redigested_mixed_pairs_and_payload(self):
        for mode, source, data in (('publication', self.pub, self.raw), ('publication', self.pub, self.full.data),
                                   ('full', self.full, self.pub.data), ('full', self.full, self.raw),
                                   ('publication', replace(self.pub, code=self.root), self.pub.data)):
            with self.subTest(mode=mode), self.assertRaisesRegex(v.VerificationError, 'lacks its CODE SHA'):
                self.verify(mode, self.redigested(source, data=data))
        for mode, source in (('publication', self.pub), ('full', self.full)):
            payload_delta = flipped(source.data, self.slot - 1)
            with self.subTest(mode=mode), self.assertRaisesRegex(v.VerificationError, 'non-digest raw DATA bytes changed'):
                self.verify(mode, self.redigested(source, data=payload_delta))

    def test_reservations_protect_entire_named_windows(self):
        for field, win in (('sections', v.PUBLISH_WINDOW), ('occupied', v.FORWARD_WINDOW)):
            m = json.loads(self.manifest)
            rows = m[field] if field == 'sections' else m['memory_layout'][field]
            rows.append(dict(component='negative-control', start=win[1] - 2, end=win[1]))
            with self.subTest(field=field), self.assertRaisesRegex(v.VerificationError, 'reserved W23 window'):
                self.verify('publication', self.pub, manifest=json.dumps(m).encode())
        with self.assertRaisesRegex(v.VerificationError, 'rejected header reservation'):
            self.verify('publication', self.pub, manifest=b'{"sections":[],"memory_layout":{"occupied":[]}}')
        with self.assertRaisesRegex(v.VerificationError, 'selected manifest: whole-file'):
            self.verify('publication', self.pub, manifest_sha256='0' * 64)

    def test_actual_elf_flags_stationary_requirement_and_section_sha(self):
        from elftools.elf.elffile import ELFFile

        def section(raw, name):
            elf = ELFFile(BytesIO(raw))
            i, sec = next((i, sec) for i, sec in enumerate(elf.iter_sections()) if sec.name == name)
            return elf['e_shoff'] + i * elf['e_shentsize'], sec

        header, sec = section(self.full.elf, '.forward_constants')
        changed = bytearray(self.full.elf)
        struct.pack_into('<I', changed, header + 8, sec['sh_flags'] | 4)
        with self.assertRaisesRegex(v.VerificationError, 'wrong execute flag for .forward_constants'):
            self.verify('full', self.redigested(self.full, elf=bytes(changed)))
        header, sec = section(self.pub.elf, '.band_record')
        changed = bytearray(self.pub.elf)
        struct.pack_into('<I', changed, header + 8, sec['sh_flags'] & ~2)
        with self.assertRaisesRegex(v.VerificationError, 'missing allocatable sections'):
            self.verify('publication', self.redigested(self.pub, elf=bytes(changed)))
        _, sec = section(self.pub.elf, '.band_publish')
        e = flipped(self.pub.elf, sec['sh_offset'])
        c = flipped(self.pub.code, sec['sh_addr'] - v.BASE)
        with self.assertRaisesRegex(v.VerificationError, 'qualified ELF section .band_publish: whole-file SHA-256 mismatch'):
            self.verify('publication', self.redigested(self.pub, elf=e, code=c))
        with self.assertRaisesRegex(v.VerificationError, 'malformed overlay ELF'):
            self.verify('full', self.redigested(self.full, elf=self.full.elf[:3]))


if __name__ == '__main__':
    unittest.main()
