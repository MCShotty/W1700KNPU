"""Do not qualify an old kernel or radio set by release string alone."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'research/checkpoints/2026-12-02-rx-event-admission'))
import verify_set as check


class QueueDeltaTests(unittest.TestCase):
    def locks(self):
        old = dict(snapshot='parent', build_directory='.build/old', kernel='6.18.64', mt76='pinned',
                   openwrt=dict(changed_files=[dict(path='version', sha256='a' * 64, mode='0o644')]))
        new = deepcopy(old)
        new.update(snapshot='ubi2-20261202-checked-npu-rxq', build_directory='.build/openwrt-ubi2-20261202-rxq')
        new['openwrt']['changed_files'].insert(0, dict(path=check.delta.PATCH, sha256=check.delta.PATCH_SHA, mode='0o644'))
        return old, new

    def trees(self):
        def f(pin):
            return dict(kind='file', sha256=pin, mode=0o644, uid=1000, gid=1000)
        old = [('.prepared_' + 'a' * 32, f(check.EMPTY)), ('Makefile', f('a' * 64)),
               (str(check.delta.SOURCE), f(check.delta.PRE))]
        new = deepcopy(old)
        new[0] = ('.prepared_' + 'b' * 32, f(check.EMPTY))
        new[2][1]['sha256'] = check.delta.POST
        return old, new

    def test_only_the_admission_patch(self):
        old, new = self.locks()
        check.delta.delta(old, new)
        for field in ('kernel', 'mt76'):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'beyond'):
                check.delta.delta(old, dict(new, **{field:'changed'}))

    def test_refuse_an_unlisted_header_or_a_different_patch(self):
        old, new = self.locks()
        new['openwrt']['changed_files'][0]['sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'beyond'):
            check.delta.delta(old, new)
        old, new = self.locks()
        new['openwrt']['changed_files'].append(dict(path='include/provider.h'))
        with self.assertRaisesRegex(ValueError, 'beyond'):
            check.delta.delta(old, new)

    def test_full_source_comparison(self):
        old, new = self.trees()
        self.assertEqual(check.compare_kernel(old, new)['changed'], [str(check.delta.SOURCE)])
        for test in ('other-file', 'mode', 'empty-stamp', 'extra', 'no-provider'):
            with self.subTest(test=test):
                old, new = self.trees()
                if test == 'other-file': new[1][1]['sha256'] = 'b' * 64
                elif test == 'mode': new[2][1]['mode'] = 0o755
                elif test == 'empty-stamp': new[0][1]['sha256'] = 'c' * 64
                elif test == 'extra': new.append(('extra', deepcopy(new[1][1])))
                else: new[-1] = deepcopy(old[-1])
                with self.assertRaises(ValueError):
                    check.compare_kernel(old, new)

    def test_wireless_allows_only_matching_empty_prepare_markers(self):
        def tree(key, cfg='c', check_stamp=True):
            stamp = '.prepared_' + key * 32 + '_' + cfg * 32
            row = dict(kind='file', sha256=check.EMPTY, uid=1000, gid=1000, mode=0o644)
            return [(stamp, row)] + ([(stamp+'_check', row.copy())] if check_stamp else []) + [('main.c', row.copy())]
        self.assertEqual(check.compare_wireless('mt76', tree('a'), tree('b'))['identical_payload_entries'], 1)
        check.compare_wireless('backports', tree('a', check_stamp=False), tree('b', check_stamp=False))
        for mutation in ('content', 'permissions', 'missing-check', 'extra', 'config', 'stamp-bytes'):
            with self.subTest(mutation=mutation):
                bad = tree('b')
                if mutation == 'content': bad[-1][1]['sha256'] = '8'*64
                elif mutation == 'permissions': bad[-1][1]['mode'] = 0o755
                elif mutation == 'missing-check': bad.pop(1)
                elif mutation == 'extra': bad.append(('another.c', bad[-1][1]))
                elif mutation == 'config': bad = tree('b', 'd')
                else: bad[0][1]['sha256'] = '1'*64
                with self.assertRaises(ValueError):
                    check.compare_wireless('mt76', tree('a'), bad)
