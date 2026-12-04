"""Stdlib negative tests; opt into the real replay with W1700K_TEST_REPO."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import stat
import unittest
from unittest.mock import patch

import export_rx_raw as tool


def synthetic():
    stock = (b'tx7 code', b'tx7 data')
    ring = (b'ring code', b'ring data')
    raw = (b'experimental code', b'experimental data')
    return tool.Reference(stock, ring, raw, (b'tx7 live', b'ring live', b'experimental live'),
                          dict(parent=dict(stage='source-ring', code_sha256=tool.digest(ring[0]),
                                           data_sha256=tool.digest(ring[1]))))


def repackage(good, replacements=None, **manifest_changes):
    """Create internally consistent (but not independently verified) metadata."""
    files = dict(good)
    files.update(replacements or {})
    manifest = json.loads(files['manifest.json'])
    manifest.update(manifest_changes)
    manifest['files'] = {n: dict(bytes=len(files[n]), sha256=tool.digest(files[n])) for n in tool.NAMES[:2]}
    files['manifest.json'] = tool.packed(manifest)
    files['SHA256SUMS'] = tool.checksums(files)
    return files


def content_cases(test, ref):
    good = tool.bundle(ref)
    tool.verify_content(good, ref)
    manifest = json.loads(good['manifest.json'])
    test.assertIs(manifest['experimental'], True)
    for flag in ('flashable', 'installable_release', 'selected_by_production_lock',
                 'loader_provisioned', 'physical_verified'):
        test.assertIs(manifest[flag], False, flag)
    for name, index in zip(tool.NAMES[:2], (0, 1), strict=True):
        for stage, pair in (('selected', ref.selected), ('scheduler', ref.scheduler)):
            with test.subTest(mixed=name, from_stage=stage), test.assertRaisesRegex(tool.Refused, 'not the rebuilt raw pair'):
                tool.verify_content(repackage(good, {name: pair[index]}), ref)
    for index, runtime in enumerate(ref.runtime_data):
        with test.subTest(runtime=index), test.assertRaisesRegex(tool.Refused, 'runtime DATA is not raw'):
            tool.verify_content(repackage(good, {'DATA.bin': runtime}), ref)
    wrong_parent = dict(stage='selected-tx7', code_sha256=tool.digest(ref.selected[0]),
                        data_sha256=tool.digest(ref.selected[1]))
    for changes in (dict(parent=wrong_parent), dict(flashable=True)):
        with test.subTest(metadata=changes), test.assertRaisesRegex(tool.Refused, 'manifest identity'):
            tool.verify_content(repackage(good, **changes), ref)
    with test.assertRaisesRegex(tool.Refused, 'SHA256SUMS'):
        tool.verify_content(dict(good, SHA256SUMS=good['SHA256SUMS'] + b'\n'), ref)


class Contents(unittest.TestCase):
    def test_mixed_runtime_and_metadata(self):
        content_cases(self, synthetic())

    def test_byte_exact_delta_even_with_recomputed_descriptor(self):
        class Image:
            CODE, SRAM = 0x84000000, 0x3e900000
            DESCRIPTOR_OFFSET, DESCRIPTOR_BYTES = 128, 128
            LOADER_SLOTS = {SRAM + 20: 4}

            @staticmethod
            def descriptor(code, data):
                return bytes(64) + bytes.fromhex(tool.digest(code)) + bytes.fromhex(tool.digest(data))

        def pair(code, payload=bytes(128)):
            return code, payload + Image.descriptor(code, payload)

        before = b'\x01\x00\x01\x00'
        jump = bytes.fromhex('6f008000')  # jal x0, +8
        body = b'\x01\x00\x82\x80'
        old, new = pair(before + bytes(28)), pair(jump + bytes(4) + body + bytes(20))
        counts = tuple(sum(a != b for a, b in zip(x, y, strict=True)) for x, y in zip(old, new, strict=True))

        def check(child):
            tool.exact_delta(Image, old, child, Image.CODE, Image.CODE + 8, before, jump, body, counts)

        tool.raw_data(Image, new)
        check(new)
        for mutant, reason in ((pair(new[0][:-1] + b'\x01'), 'CODE delta'),
                               (pair(new[0], b'\x01' + bytes(127)), 'DATA delta')):
            tool.raw_data(Image, mutant)  # descriptor consistency alone would pass
            with self.assertRaisesRegex(tool.Refused, reason):
                check(mutant)
        with self.assertRaisesRegex(tool.Refused, 'provisioned loader slot'):
            tool.raw_data(Image, pair(new[0], bytes(20) + b'\x01' + bytes(107)))


def tmp_parent(test):
    base = Path(os.environ.get('W1700K_TEST_TMPFS', '/dev/shm'))
    stack = ExitStack()
    test.addCleanup(stack.close)
    try:
        fd, _, mid = stack.enter_context(tool.destination(base / 'w1700k-rx-ingress-probe'))
        work = stack.enter_context(tool.workspace(fd, mid))
    except (OSError, tool.Refused) as exc:
        test.skipTest(f'no usable test tmpfs: {exc}')
    return Path(os.readlink(tool.fd_path(work)))


class Paths(unittest.TestCase):
    def setUp(self):
        self.home = tmp_parent(self)
        self.out = self.home / 'w1700k-rx-ingress-test'
        self.package = synthetic()

    @patch.object(tool, 'replay')
    def test_path_misuse_fails_before_build(self, replay):
        self.out.mkdir(mode=0o700)
        dangling = self.home / 'w1700k-rx-ingress-link'
        dangling.symlink_to(self.home / 'absent')
        alias = self.home / 'alias'
        alias.symlink_to(self.home, target_is_directory=True)
        for path in ('w1700k-rx-ingress-relative', str(self.home / 'arbitrary'),
                     f'{self.home}/../w1700k-rx-ingress-traversal', '/proc/w1700k-rx-ingress-non-tmpfs',
                     str(self.out), str(dangling), str(alias / 'w1700k-rx-ingress-child')):
            with self.subTest(path=path), self.assertRaises((OSError, tool.Refused)):
                tool.operate('export', self.home, path)
        replay.assert_not_called()
        self.assertEqual(list(self.out.iterdir()), [])
        self.assertTrue(dangling.is_symlink())
        self.assertFalse((self.home / 'w1700k-rx-ingress-child').exists())
        self.assertEqual(set(self.home.iterdir()), {self.out, dangling, alias})

    def test_export_only_four_private_regular_files_and_verify(self):
        with patch.object(tool, 'replay', return_value=self.package) as replay:
            tool.operate('export', self.home, self.out)
            self.assertEqual(stat.S_IMODE(self.out.stat().st_mode), 0o700)
            self.assertEqual({p.name for p in self.out.iterdir()}, set(tool.NAMES))
            for n, expected in tool.bundle(self.package).items():
                p = self.out / n
                self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
                self.assertEqual(p.read_bytes(), expected)
            tool.operate('verify', self.home, self.out)
            self.assertEqual(replay.call_count, 2)

            extra = self.out / 'extra.elf'
            extra.touch()
            with self.assertRaisesRegex(tool.Refused, 'unexpected directory entries'):
                tool.operate('verify', self.home, self.out)
            extra.unlink()

            code = self.out / 'CODE.bin'
            code.unlink()
            code.symlink_to('DATA.bin')
            with self.assertRaises(OSError):
                tool.operate('verify', self.home, self.out)
            self.assertEqual(replay.call_count, 2)
        self.assertEqual(list(self.home.iterdir()), [self.out])

    def test_freshness_is_atomic_and_failure_leaves_no_final_output(self):
        def race(_repo, _scratch):
            self.out.mkdir(mode=0o700)  # empty: rename without NOREPLACE would overwrite it
            return self.package

        with patch.object(tool, 'replay', side_effect=race), self.assertRaises(FileExistsError):
            tool.operate('export', self.home, self.out)
        self.assertEqual(list(self.out.iterdir()), [])
        self.out.rmdir()
        with patch.object(tool, 'replay', side_effect=tool.Refused('no verified evidence')):
            with self.assertRaisesRegex(tool.Refused, 'no verified evidence'):
                tool.operate('export', self.home, self.out)
        self.assertEqual(list(self.home.iterdir()), [])


@unittest.skipUnless(os.environ.get('W1700K_TEST_REPO'), 'set W1700K_TEST_REPO for the real offline replay')
class RealReplay(unittest.TestCase):
    def test_raw_and_real_c_runtime_are_distinct(self):
        repo = Path(os.environ['W1700K_TEST_REPO']).resolve(strict=True)
        lock = repo / 'firmware/source-lock.json'
        original = lock.read_bytes()
        home = tmp_parent(self)
        out = home / 'w1700k-rx-ingress-real'
        original_replay = tool.replay
        references = []

        def collect(repo, scratch):
            ref = original_replay(repo, scratch)
            references.append(ref)
            return ref

        with patch.object(tool, 'replay', side_effect=collect):
            tool.operate('export', repo, out)
            tool.operate('verify', repo, out)
        first, second = references
        self.assertEqual(tool.bundle(first), tool.bundle(second))
        self.assertEqual(tool.pair_id(first.raw), tool.FINAL_PAIR)
        self.assertEqual(tool.digest(first.runtime_data[-1]), tool.FINAL_RUNTIME)
        content_cases(self, first)
        runtime_bundle = repackage(tool.bundle(first), {'DATA.bin': first.runtime_data[-1]})
        for n, content in runtime_bundle.items():
            (out / n).write_bytes(content)
        with patch.object(tool, 'replay', return_value=second):
            with self.assertRaisesRegex(tool.Refused, 'runtime DATA is not raw'):
                tool.operate('verify', repo, out)
        self.assertEqual(lock.read_bytes(), original)
        self.assertEqual(list(home.iterdir()), [out])


if __name__ == '__main__':
    unittest.main()
