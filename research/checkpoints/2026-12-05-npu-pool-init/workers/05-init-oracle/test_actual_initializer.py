"""Receipt parsing and checks without a runtime or any original files."""

from hashlib import sha256
import json
import os
import unittest

from actual_initializer import ReceiptError, actual_inputs, verify_receipts


# Facts transcribed from s2/s7/s10/s15/s16. These hashes are comparison
# vectors, not a BOOT file pin or hashes from the implementation under test.
FILL = {
    'small': (16384, 0x84004ED2, 0x84004EDE, 0x84004ECA, 0x8405928C,
              '9c1ee6936d8100f8e31a62dfb164ab48b476f792f55332bfdebd3390cf3b3470',
              '139bab194f43b3569309d8192131d6ce7e6a8ae863607603999f9590c640b2a5'),
    'regular': (28672, 0x84004EF6, 0x84004F02, 0x84004EEE, 0x8405928C,
                '1122136cb4039dc6a09c4a6c3f5d0687cff41b60119d3a7a89bca2db0508f7fc',
                '8c978811e6e08c2acec48b8e4b67f8673f0d17437e3c6adc9503265ac18241e3'),
    'zero': (28672, 0x84004F1E, 0x84004F28, 0x84004F16, 0x840592AC,
             '922080143d22a2c80fa2b6acf715a71f8a7e0c17bf5306f24493612001647cb5',
             '4f81904a9b06c58572a0e5769b3b4ffb99e7bd4be88ee8c2b64a804f483d9dc6'),
}


def encode(obj, **kwargs):
    return json.dumps(obj, sort_keys=True, **kwargs).encode('utf-8')


def bind_pair(boot, pair, linked):
    boot['pair'] = linked['pair'] = sha256(encode(pair)).hexdigest()


def scene():
    # Synthetic JSON data; in particular, no authentic loader/digest provenance
    # is claimed by these fabricated receipts or the positive parser test.
    parent_code, child_code, elf, runtime = ('1' * 64, '2' * 64, '3' * 64, '4' * 64)
    syms = {
        'w26_small_route': dict(pc=0x84059000, bytes=160),
        'w26_regular_route': dict(pc=0x840590A0, bytes=160),
        'w26_zero_route': dict(pc=0x84059140, bytes=160),
        'w26_index_fill': dict(pc=0x84059284, bytes=28),
        'w26_zero_fill': dict(pc=0x840592A0, bytes=30),
    }
    pair = dict(physical=False, production_selected=False,
                build=dict(parent_code=parent_code, code=child_code, elf=elf,
                           loops={k: dict(halfwords=n, site=site, join=join)
                                  for k, (n, site, join, *_) in FILL.items()},
                           sections={'.pool_routes': dict(pc=0x84059000, bytes=644),
                                     '.pool_text': dict(pc=0x84059284, bytes=58),
                                     **{'.hook_' + k: dict(pc=t[1], bytes=4) for k, t in FILL.items()}},
                           symbols=syms),
                loader=dict(rows=dict(candidate=dict(copied=child_code, runtime_data=runtime))))
    linked = dict(physical=False, elf=elf, ghidra={k: v.copy() for k, v in syms.items()})
    boot = dict(schema='w26-pool-cold/v1', scope='two-loader-resets/normal-cold/pre-use-pool-initialization',
                observer_writes=False, forced_ready=False, physical=False,
                cohorts={k: dict(pre=dict(code=dict(sha256=code), runtime_data=dict(sha256=data)))
                         for k, code, data in (('parent', parent_code, '5' * 64), ('child', child_code, runtime))},
                initializer={})
    for k in ('parent', 'child'):
        sp = 0x46400FB0 if k == 'parent' else 0x46410FB0
        boot['initializer'][k] = dict(
            public=[['entry', 0, 0x84004E76, 0x84000170], ['returned', 0, 0x84000170, 0]],
            getters=[[138, 0x84004ECA, sp], [18, 0x84004EEE, sp], [29, 0x84004F2C, sp]],
            loops={label: dict(halfwords=n, ordered=order, contents=body, sp=sp, ra=ra,
                               rejoin=join, all_registers_matched=True,
                               store_pcs=[pc if k == 'parent' else linked_pc])
                   for label, (n, pc, join, ra, linked_pc, order, body) in FILL.items()},
            rejoin_order=['small', 'regular', 'zero'], pointer_publications_match=True, reinit_public_entries=0,
            resident_reads=[[0x84004F0A, False], [0x84004F16, True]], wait_entries=1,
            sources=[] if k == 'parent' else [
                dict(loop='small', count=16384, entry=0x84059284, link=0x8405904C),
                dict(loop='regular', count=28672, entry=0x84059284, link=0x840590EC),
                dict(loop='zero', count=28672, entry=0x840592A0, link=0x84059194),
            ],
            sequence=[
                ['store', 'secondary-pop-selector', 4, 28], ['store', 'secondary-pop-companion', 4, 0],
                ['store', 'secondary-put-selector', 4, 29], ['store', 'secondary-put-companion', 4, 0],
                ['store', 'regular-pop-selector', 4, 19], ['store', 'regular-pop-companion', 4, 0],
                ['store', 'regular-put-selector', 4, 20], ['store', 'regular-put-companion', 4, 0],
                ['getter', 138, 0x84004ECA], ['store', 'secondary-pointer', 4, '8a'],
                ['fill', 'small', 16384, FILL['small'][5]],
                ['store', 'secondary-consumer', 2, 0], ['store', 'secondary-producer', 2, 0],
                ['getter', 18, 0x84004EEE], ['store', 'regular-pointer', 4, '12'],
                ['fill', 'regular', 28672, FILL['regular'][5]],
                ['resident', 0x84004F0A, False], ['wait', 100, 0x84004F16], ['resident', 0x84004F16, True],
                ['fill', 'zero', 28672, FILL['zero'][5]],
                ['getter', 29, 0x84004F2C], ['store', 'last-pointer', 4, '1d'],
                ['store', 'regular-consumer', 2, 0], ['store', 'regular-producer', 2, 0],
            ])
    bind_pair(boot, pair, linked)
    return boot, pair, linked


def check(boot, pair, linked, **kwargs):
    return verify_receipts(encode(boot, **kwargs), encode(pair), encode(linked))


class SyntheticReceipts(unittest.TestCase):
    def test_complete_summary_and_boot_refresh(self):
        receipts = scene()
        summary, pretty = check(*receipts), check(*receipts, indent=2)
        self.assertNotEqual(summary.pop('boot_sha256'), pretty.pop('boot_sha256'))
        self.assertEqual(summary, pretty)
        self.assertEqual(summary['public'], [['entry', 0, 0x84004E76, 0x84000170], ['returned', 0, 0x84000170, 0]])
        self.assertEqual([g['link'] for g in summary['getters']], [0x84004ECA, 0x84004EEE, 0x84004F2C])
        self.assertEqual((summary['sequence_markers'], summary['fixed_stores'], summary['fill_stores'],
                          summary['observed_builder_writes']), (24, 15, 73728, 73743))
        self.assertEqual((summary['setup_word_stores'], summary['pointer_word_stores'],
                          summary['cursor_halfword_stores']), (8, 3, 4))
        self.assertEqual(summary['wait_entries'], 1)
        self.assertFalse(summary['already_resident_fixture_observed'])
        for k, first, last in (('small', 9, 16392), ('regular', 16396, 45067), ('zero', 45068, 73739)):
            r = summary['fills'][k]
            self.assertEqual((r['halfwords'], r['width_bytes'], r['write_ordinals']), (FILL[k][0], 2, [first, last]))
            self.assertEqual((r['ordered_sha256'], r['contents_sha256']), FILL[k][5:])
            self.assertEqual((r['parent_store_pcs'], r['child_store_pcs']), ([FILL[k][1]], [FILL[k][4]]))

    def test_requires_expanded_timeline_and_real_wait(self):
        boot, pair, linked = scene()
        del boot['initializer']['parent']['sequence']
        with self.assertRaisesRegex(ReceiptError, r'parent\.sequence: need refreshed BOOT.json'):
            check(boot, pair, linked)
        boot, pair, linked = scene()
        # A consistent no-wait fixture is not this cold observation.
        for row in boot['initializer'].values():
            row['wait_entries'] = 0
            row['resident_reads'] = [[0x84004F0A, True]]
            row['sequence'][16:19] = [['resident', 0x84004F0A, True]]
        with self.assertRaisesRegex(ReceiptError, 'wait_entries'):
            check(boot, pair, linked)

    def test_store_widths_and_payloads_even_if_cohorts_agree(self):
        stores = (0, 1, 2, 3, 4, 5, 6, 7, 9, 11, 12, 14, 21, 22, 23)
        for i in stores:
            with self.subTest(marker=i):
                boot, pair, linked = scene()
                for r in boot['initializer'].values():
                    event = r['sequence'][i]
                    event[2] = 4 if event[2] == 2 else 2
                with self.assertRaisesRegex(ReceiptError, rf'parent\.sequence\[{i}\]\[2\]'):
                    check(boot, pair, linked)
        for i, bad_value in ((0, 19), (1, False), (9, '12'), (14, '8a'), (21, '12'), (23, 1)):
            with self.subTest(marker=i, payload=bad_value):
                boot, pair, linked = scene()
                boot['initializer']['child']['sequence'][i][3] = bad_value
                with self.assertRaisesRegex(ReceiptError, rf'child\.sequence\[{i}\]\[3\]'):
                    check(boot, pair, linked)
        boot, pair, linked = scene()
        boot['initializer']['child']['pointer_publications_match'] = False
        with self.assertRaisesRegex(ReceiptError, 'child.pointer_publications_match'):
            check(boot, pair, linked)

    def test_order_checks_cross_phase_edges(self):
        for i, j in ((8, 9), (10, 11), (11, 12), (15, 16), (17, 18), (18, 19), (19, 20), (20, 21), (22, 23)):
            with self.subTest(swap=(i, j)):
                boot, pair, linked = scene()
                seq = boot['initializer']['parent']['sequence']
                seq[i], seq[j] = seq[j], seq[i]
                with self.assertRaisesRegex(ReceiptError, rf'parent\.sequence\[{i}\]'):
                    check(boot, pair, linked)
        boot, pair, linked = scene()
        seq = boot['initializer']['child']['sequence']
        seq[17][1] = 99
        with self.assertRaisesRegex(ReceiptError, r'child\.sequence\[17\]\[1\]'):
            check(boot, pair, linked)

    def test_zero_fill_order_not_just_unchanged_contents(self):
        boot, pair, linked = scene()
        backwards = sha256()
        for i in reversed(range(28672)):
            backwards.update((2 * i).to_bytes(4, 'little') + b'\x00\x00')
        # Matched cohorts, counts and memory; offset stream runs backwards.
        for row in boot['initializer'].values():
            row['loops']['zero']['ordered'] = row['sequence'][19][3] = backwards.hexdigest()
        with self.assertRaisesRegex(ReceiptError, r'parent\.sequence\[19\]\[3\]'):
            check(boot, pair, linked)

    def test_loop_rows_independent_of_sequence_markers(self):
        for field, bad in (('halfwords', 28671), ('ordered', '0' * 64), ('contents', '0' * 64),
                           ('rejoin', 0x84004F28), ('all_registers_matched', False)):
            with self.subTest(field=field):
                boot, pair, linked = scene()
                boot['initializer']['child']['loops']['regular'][field] = bad
                with self.assertRaisesRegex(ReceiptError, rf'child\.regular\.{field}'):
                    check(boot, pair, linked)

    def test_cold_callers_links_and_bounds(self):
        for loc, index, value in (('public', (0, 3), 0x84000172), ('public', (1, 3), False),
                                  ('getters', (2, 0), 18), ('getters', (2, 1), 0x84004F34),
                                  ('getters', (1, 2), 0x46410FC0), ('resident_reads', (0, 1), 0)):
            with self.subTest(loc=loc, index=index):
                boot, pair, linked = scene()
                boot['initializer']['child'][loc][index[0]][index[1]] = value
                with self.assertRaisesRegex(ReceiptError, rf'child\.{loc}'):
                    check(boot, pair, linked)
        for side, pc in (('parent', 0x84004EF6), ('child', 0x840592A0)):
            with self.subTest(side=side):
                boot, pair, linked = scene()
                boot['initializer'][side]['loops']['small']['store_pcs'] = [pc]
                with self.assertRaisesRegex(ReceiptError, rf'{side}\.small\.store_pcs'):
                    check(boot, pair, linked)
        boot, pair, linked = scene()
        boot['initializer']['child']['sources'][0]['link'] = 0x840590EC  # other route
        with self.assertRaisesRegex(ReceiptError, r'child\.sources\.small\.link'):
            check(boot, pair, linked)

    def test_pair_binds_raw_receipt_and_code_cohorts(self):
        boot, pair, linked = scene()
        with self.assertRaisesRegex(ReceiptError, r'BOOT\.pair'):
            verify_receipts(encode(boot), encode(pair, indent=2), encode(linked))
        boot['cohorts']['parent']['pre']['code']['sha256'] = pair['build']['code']
        with self.assertRaisesRegex(ReceiptError, r'parent\.pre\.code'):
            check(boot, pair, linked)
        boot, pair, linked = scene()
        linked['ghidra']['w26_index_fill']['bytes'] -= 2
        with self.assertRaisesRegex(ReceiptError, 'Ghidra bounds differ from PAIR'):
            check(boot, pair, linked)
        boot, pair, linked = scene()
        pair['build']['loops']['regular']['halfwords'] -= 1
        bind_pair(boot, pair, linked)  # matching file hash alone is not enough
        with self.assertRaisesRegex(ReceiptError, r'PAIR\.build\.loops\.regular\.halfwords'):
            check(boot, pair, linked)


@unittest.skipUnless(os.environ.get('W26_ACTUAL') == '1', 'set W26_ACTUAL=1 for hosted cold receipts')
class HostedReceipts(unittest.TestCase):
    def test_actual_initializer(self):
        report = actual_inputs()
        self.assertEqual((report['sequence_markers'], report['fixed_stores'], report['observed_builder_writes']),
                         (24, 15, 73743))
        self.assertEqual([report['fills'][k]['halfwords'] for k in ('small', 'regular', 'zero')], [16384, 28672, 28672])
        self.assertEqual(report['resident_reads'], [[0x84004F0A, False], [0x84004F16, True]])
        self.assertEqual(report['wait_entries'], 1)
        self.assertFalse(report['already_resident_fixture_observed'])


if __name__ == '__main__':
    unittest.main()
