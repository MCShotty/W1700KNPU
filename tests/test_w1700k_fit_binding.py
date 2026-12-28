"""Default FIT selection and exact packaged-module provenance, without a build or board."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import npu_isolated_world as world
import verify_merged_image as image


class ImageVersionTests(unittest.TestCase):
    def test_real_integrated_tx_label_and_rehashed_wrong_variants(self):
        project = Path(__file__).resolve().parents[1]
        lock = json.loads((project / 'firmware/source-lock.json').read_bytes())
        label = (project / 'firmware/overlay/openwrt/version').read_text().strip()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            recipe = root / 'package/kernel/mt76/Makefile'
            recipe.parent.mkdir(parents=True)
            recipe.write_text(f"PKG_SOURCE_DATE:=2026-10-28\nPKG_SOURCE_VERSION:={lock['mt76']}\n")
            files = {row['path']: row for row in lock['openwrt']['changed_files']}
            files['package/kernel/mt76/Makefile']['sha256'] = image.sha(recipe)
            self.assertEqual(image.image_versions(project, root, lock)[1], label)
            stale = root / 'version'
            stale.write_text(label + '-stale\n')
            with self.assertRaisesRegex(ValueError, 'Prepared version'):
                image.image_versions(project, root, lock)
            stale.unlink()
            with self.assertRaisesRegex(ValueError, 'Integrated source'):
                image.image_versions(project, root, dict(lock, official_openwrt_integrated='0' * 40))
            version = root / 'firmware/overlay/openwrt/version'
            version.parent.mkdir(parents=True)
            for wrong in (label.rsplit('-', 1)[0], label + '1', label + '-extra',
                          label.replace(lock['official_openwrt_integrated'][:10], lock['openwrt']['base'][:10])):
                with self.subTest(wrong=wrong), self.assertRaisesRegex(ValueError, 'pinned carrier'):
                    version.write_text(wrong + '\n')
                    files['version']['sha256'] = image.sha(version)
                    image.image_versions(root, root, lock)

    def test_locked_recipe_and_version_select_paths_not_host_or_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            recipe = root / 'package/kernel/mt76/Makefile'
            version = root / 'firmware/overlay/openwrt/version'
            for path in (recipe, version):
                path.parent.mkdir(parents=True)
            mt76 = 'f' * 40
            version.write_text('r12345-merged-aaaaaaaaaa\n')
            recipe.write_text(f'PKG_SOURCE_DATE:=2026-10-28\nPKG_SOURCE_VERSION:={mt76}\n')
            lock = {'kernel': '6.18.64', 'mt76': mt76, 'openwrt': {'base': 'a' * 40, 'changed_files': [
                {'path': 'version', 'sha256': image.sha(version)},
                {'path': 'package/kernel/mt76/Makefile', 'sha256': image.sha(recipe)}]}}
            self.assertEqual(image.image_versions(root, root, lock),
                             ('6.18.64', 'r12345-merged-aaaaaaaaaa', 'mt76-2026.10.28~ffffffff'))
            for field, wrong in (('kernel', '../escape'), ('mt76', 'd' * 40)):
                with self.subTest(field=field), self.assertRaises(ValueError):
                    image.image_versions(root, root, dict(lock, **{field: wrong}))
            lock['openwrt']['base'] = 'b' * 40
            with self.assertRaisesRegex(ValueError, 'pinned carrier'):
                image.image_versions(root, root, lock)
            recipe.write_text(recipe.read_text() + '# stale\n')
            with self.assertRaisesRegex(ValueError, 'source lock'):
                image.image_versions(root, root, lock)


class DefaultConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.types = {'ka': 'kernel', 'da': 'flat_dt', 'ra': 'filesystem',
                      'kb': 'kernel', 'db': 'flat_dt', 'rb': 'filesystem'}
        self.config = 'board-a'
        self.props = {'kernel': b'ka\0', 'fdt': b'da\0', 'loadables': b'ra\0'}

    def select(self):
        def prop(path, node, key, kind):
            self.assertEqual(kind, 'bx')
            data = (self.config.encode() + b'\0' if (node, key) == ('/configurations', 'default')
                    else self.props[key])
            return ' '.join(f'{x:x}' for x in data)

        def run(args):
            if args[1] == '-l' and args[-1] == '/configurations':
                return b'board-a\nboard-b\n'
            self.assertEqual((args[1], args[-1]), ('-p', '/configurations/board-a'))
            return ('\n'.join(['description', *self.props]) + '\n').encode()

        with patch.object(image, 'prop', side_effect=prop), patch.object(image, 'run', side_effect=run):
            return image.select_fit_configuration(Path('candidate.itb'), self.types)

    def test_named_default_not_last_component_of_type(self):
        self.assertEqual(self.select(), dict(name='board-a', kernel='ka', fdt='da', rootfs='ra'))

    def test_reordered_subimages_do_not_change_selection(self):
        expected = self.select()
        self.types = dict(reversed(self.types.items()))
        self.assertEqual(self.select(), expected)

    def test_missing_default_or_member_does_not_fall_back(self):
        self.config = 'other'
        with self.assertRaises(ValueError): self.select()
        self.config = 'board-a'
        del self.types['ra']
        with self.assertRaises(ValueError): self.select()

    def test_wrong_role_and_missing_property_are_refused(self):
        for key, value in [('kernel', b'da\0'), ('fdt', b'ra\0'), ('loadables', b'kb\0')]:
            with self.subTest(key=key), patch.dict(self.props, {key:value}), self.assertRaises(ValueError):
                self.select()
        del self.props['loadables']
        with self.assertRaises(ValueError): self.select()

    def test_ambiguous_or_unsupported_boot_layout_is_refused(self):
        for key, value in [('kernel', b'ka\0kb\0'), ('fdt', b'da\0db\0'),
                           ('loadables', b'ra\0rb\0'), ('ramdisk', b'ra\0')]:
            with self.subTest(key=key), patch.dict(self.props, {key:value}), self.assertRaises(ValueError):
                self.select()

    def test_reference_is_one_terminated_node_name(self):
        for value in (b'', b'ra', b'ra\0\0', b'ra rb\0', b'/images/ra\0', b'\xff\0'):
            with self.subTest(value=value), patch.dict(self.props, {'loadables':value}), self.assertRaises(ValueError):
                self.select()


@unittest.skipUnless(all(shutil.which(t) for t in ('fdtput', 'fdtget', 'dumpimage')), 'FIT host tools unavailable')
class FitExtractionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.fit = self.root / 'fixture.itb'
        # Packed empty v17 FDT from libfdt; fdtput builds two configurations
        # with inert string payloads. No compiler, real firmware or board.
        self.fit.write_bytes(bytes.fromhex(
            'd00dfeed00000048000000380000004800000028000000110000001000000000'
            '0000000000000010000000000000000000000000000000000000000100000000'
            '0000000200000009'))
        self.put('/', 'description', 'Fixture')
        self.put('/', 'timestamp', '0', kind='x')
        self.values = {}
        for board in ('a', 'b'):
            for key, role in [('kernel', 'kernel'), ('fdt', 'flat_dt'), ('loadables', 'filesystem')]:
                name = key + '-' + board
                node = '/images/' + name
                data = name.encode()
                self.values[name] = data
                for k, v in [('description', name), ('type', role), ('arch', 'arm64'), ('compression', 'none')]:
                    self.put(node, k, v)
                self.put(node, 'data', *data.hex(' ').split(), kind='bx')
                self.put(node + '/hash-1', 'algo', 'sha256')
                self.put(node + '/hash-1', 'value', *hashlib.sha256(data).digest().hex(' ').split(), kind='bx')
                self.put('/configurations/board-' + board, key, name)
        self.put('/configurations', 'default', 'board-a')

    def put(self, node, prop, *values, kind='s'):
        subprocess.run(['fdtput', '-p', '-t', kind, self.fit, node, prop, *values], check=True, capture_output=True)

    def test_switching_only_the_default_selects_different_verified_payloads(self):
        for board in ('a', 'b'):
            self.put('/configurations', 'default', 'board-' + board)
            out = self.root / board
            out.mkdir()
            config, rows, paths = image.extract_fit_components(self.fit, out)
            self.assertEqual(config['name'], 'board-' + board)
            self.assertEqual(len(rows), 6)
            for key, prefix in [('kernel', 'kernel'), ('fdt', 'fdt'), ('rootfs', 'loadables')]:
                self.assertEqual(paths[key].read_bytes(), self.values[prefix + '-' + board])

    def test_hash_checks_still_cover_unselected_nodes(self):
        self.put('/images/kernel-b', 'data', '01', kind='bx')
        out = self.root / 'bad'
        out.mkdir()
        with self.assertRaises(AssertionError):
            image.extract_fit_components(self.fit, out)


class PackagedModuleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.build = self.root / 'build'
        self.tool = self.build / 'staging_dir/toolchain-aarch64_cortex-a53_gcc-14.4.0_musl/bin/aarch64-openwrt-linux-musl-objcopy'
        self.tool.parent.mkdir(parents=True)
        self.tool.write_bytes(b'tool identity')
        self.config = self.root / 'firmware/build.config'
        self.config.parent.mkdir()
        self.config.write_text('CONFIG_KERNEL_KALLSYMS=y\nCONFIG_GCC_VERSION="14.4.0"\n'
                               'CONFIG_TARGET_ARCH_PACKAGES="aarch64_cortex-a53"\nCONFIG_TARGET_SUFFIX="musl"\n'
                               '# CONFIG_KERNEL_PROFILING is not set\n# CONFIG_NO_STRIP is not set\n')
        (self.build / '.config').write_bytes(self.config.read_bytes())
        self.files = {}
        self.packaged = {}
        for name in ('airoha_npu.ko', 'mt76.ko', 'mt76-connac-lib.ko', 'mt7996e.ko'):
            ref = self.root / name
            ref.write_bytes(b'debug:' + name.encode())
            self.files[name] = image.sha(ref)
            self.packaged[name] = hashlib.sha256(name.encode()).hexdigest()
        self.linked = dict(artifacts=self.files, receipt='producer.json', receipt_sha256='7'*64,
                           source_lock_sha256='9'*64)

    def compare(self):
        def objcopy(args):
            self.assertEqual(Path(args[0]), self.tool)
            self.assertIn('--strip-unneeded', args)
            self.assertIn('__this_module', args)
            src, dest = map(Path, args[-2:])
            self.assertNotEqual(src, dest)
            self.assertFalse(dest.exists())
            dest.write_bytes(src.read_bytes().removeprefix(b'debug:'))
            return b''
        with patch.object(image, 'run', side_effect=objcopy):
            return image.compare_packaged_modules(self.root, self.build, self.linked, self.packaged, self.root)

    def test_exact_four_transformed_bytes_and_preserved_inputs(self):
        row = self.compare()
        self.assertTrue(row['matches'])
        self.assertEqual(set(row['modules']), set(self.files))
        for name, details in row['modules'].items():
            self.assertEqual(details['linked_sha256'], image.sha(self.root / name))
            self.assertEqual(details['expected_packaged_sha256'], self.packaged[name])
            self.assertEqual(details['actual_packaged_sha256'], self.packaged[name])
        self.assertEqual(row['producer_sha256'], self.linked['receipt_sha256'])

    def test_matching_three_is_not_a_current_image(self):
        self.packaged['mt7996e.ko'] = 'a'*64
        result = self.compare()
        self.assertFalse(result['matches'])
        self.assertEqual(result['mismatches'], ['mt7996e.ko'])

    def test_missing_artifact_or_mutated_source_is_rejected(self):
        with patch.dict(self.packaged, clear=True), self.assertRaises(ValueError):
            self.compare()
        (self.root / 'mt76.ko').write_bytes(b'changed')
        with self.assertRaises(ValueError): self.compare()

    def test_unsupported_locked_packaging_is_rejected(self):
        original = self.config.read_text()
        for line in ('CONFIG_NO_STRIP=y', 'CONFIG_KERNEL_PROFILING=y'):
            with self.subTest(line=line):
                self.config.write_text(original + line + '\n')
                (self.build / '.config').write_bytes(self.config.read_bytes())
                with self.assertRaises(ValueError): self.compare()

    def test_mismatched_build_config_is_not_used_as_packaging_authority(self):
        with (self.build / '.config').open('a') as stream:
            stream.write('CONFIG_OTHER=y\n')
        with self.assertRaises(ValueError): self.compare()

    def test_uses_locked_toolchain_not_other_installed_version(self):
        other = Path(str(self.tool).replace('gcc-14.4.0_', 'gcc-13.1.0_'))
        other.parent.mkdir(parents=True)
        other.write_bytes(b'other')
        self.assertTrue(self.compare()['matches'])
        self.tool.unlink()
        with self.assertRaises(ValueError): self.compare()

    def test_packaged_file_is_not_itself_normalized(self):
        self.packaged['mt76.ko'] = self.files['mt76.ko']
        self.assertEqual(self.compare()['mismatches'], ['mt76.ko'])

    def test_tool_must_belong_to_the_selected_build(self):
        staging = self.build / 'staging_dir'
        saved = self.root / 'other-build-staging'
        staging.rename(saved)
        try:
            staging.symlink_to(saved, target_is_directory=True)
        except OSError as error:
            if getattr(error, 'winerror', None) == 1314:
                self.skipTest('Windows account lacks symlink privilege')
            raise
        with patch.object(image, 'run') as unneeded, self.assertRaises(ValueError):
            image.compare_packaged_modules(self.root, self.build, self.linked, self.packaged, self.root)
        unneeded.assert_not_called()

    def test_wrong_producer_pin_is_rejected_before_consumption(self):
        receipt = self.root / 'producer.json'
        receipt.write_text('{}')
        with patch('npu_world_sources.linked_module_sources') as verified, self.assertRaises(ValueError):
            image.bound_producer(self.root, receipt, '0'*64)
        verified.assert_not_called()

    def test_producer_view_requires_the_same_root_and_no_writable_overlay(self):
        view = self.root / 'view'
        view.mkdir()
        self.assertEqual(image.producer_input_root(self.root, None), self.root)
        for wrong in (self.root, view):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                image.producer_input_root(self.root, wrong)
        with patch.object(Path, 'samefile', return_value=True), patch.object(image, 'os') as os_mock:
            os_mock.ST_RDONLY = 1
            for writable in (view, view / '.build/merged-openwrt', view / '.local/merge-nonoc-20260923'):
                os_mock.statvfs.side_effect = lambda path: SimpleNamespace(f_flag=int(path != writable))
                with self.subTest(writable=writable), self.assertRaises(ValueError):
                    image.producer_input_root(self.root, view)
            os_mock.statvfs.side_effect = lambda path: SimpleNamespace(f_flag=1)
            (view / 'firmware').mkdir()
            for name in ('source-lock.json', 'build.config'):
                (self.root / 'firmware' / name).write_text(name)
                (view / 'firmware' / name).write_text(name)
            self.assertEqual(image.producer_input_root(self.root, view), view)
            (view / 'firmware/source-lock.json').write_text('unrelated')
            with self.assertRaisesRegex(ValueError, 'differs from the image workspace'):
                image.producer_input_root(self.root, view)

    def test_new_image_is_not_the_original_producer_input(self):
        from test_npu_combined_world_sources import CombinedProducerTests
        with tempfile.TemporaryDirectory() as tmp:
            _, source, _, _, _, _, _, receipt, record = CombinedProducerTests().fixture(tmp)
            old = '.build/merged-openwrt/bin/w1700k.itb'
            target = source / old
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b'previous image observed during module compilation')
            record['inputs'][old] = image.sha(target)
            receipt.write_text(json.dumps(record))
            relative, pin = receipt.relative_to(source), image.sha(receipt)
            frozen = self.root / 'frozen'
            shutil.copytree(source, frozen)
            target.write_bytes(b'new image produced at the very same pathname')
            with self.assertRaisesRegex(AssertionError, 'combined-input-drift'):
                image.bound_producer(source, relative, pin)
            checked = image.bound_producer(frozen, relative, pin)
            self.assertEqual(checked['inputs'][old], image.sha(frozen / old))
            self.assertEqual(len(checked['artifacts']), 4)
            (frozen / old).write_bytes(b'changed reference')
            with self.assertRaisesRegex(AssertionError, 'combined-input-drift'):
                image.bound_producer(frozen, relative, pin)

    def test_world_mounts_the_unshadowed_reference_after_private_tmp(self):
        frozen, session = Path('/frozen'), Path('/session')
        command = world.command(frozen, session, 'fixture', {}, False)
        pos = command.index(str(world.PRODUCER_VIEW))
        self.assertEqual(command[pos-2:pos], ['--ro-bind', str(frozen)])
        self.assertGreater(pos, command.index('--bind'))

    def test_cli_refuses_unbound_or_absolute_receipt_for_separate_view(self):
        for extra in ([], ['--module-receipt', str(self.root / 'not-read'), '--expected-producer-sha256', 'a'*64]):
            result = subprocess.run([sys.executable, '-B', image.__file__, '--frozen-producer-root', str(self.root),
                                     *extra], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn('snapshot-relative pinned module receipt', result.stderr)

    def test_world_rejects_missing_or_wrong_receipt_even_after_zero_exit(self):
        name = 'test-world'
        work = self.root / (name + '-image')
        work.mkdir()
        path = work / 'result.json'
        image_row = dict(passed=True, source_lock_sha256=self.linked['source_lock_sha256'],
                         pinned_module_bytes_verified=True,
                         selected_modules={n: {'sha256': h} for n, h in self.packaged.items()})
        with patch.object(world, 'WORK', self.root), patch.object(world.subprocess, 'run',
                return_value=subprocess.CompletedProcess([], 0)) as run:
            for binding in (None, dict(matches=True, producer_sha256='b'*64), self.compare() | dict(matches=False)):
                path.write_text(json.dumps(image_row | dict(packaged_module_provenance=binding)))
                with self.assertRaises(ValueError):
                    world.verify_world_image(name, self.linked['source_lock_sha256'], self.linked)
            path.write_text(json.dumps(image_row | dict(packaged_module_provenance=self.compare())))
            receipt, _ = world.verify_world_image(name, self.linked['source_lock_sha256'], self.linked)
            self.assertTrue(receipt['passed'])
            args = run.call_args.args[0]
            self.assertIn(self.linked['receipt'], args)
            self.assertIn(self.linked['receipt_sha256'], args)
            self.assertEqual(args[args.index('--frozen-producer-root') + 1], str(world.PRODUCER_VIEW))

    def test_world_does_not_trust_a_match_flag_without_the_four_bytestring_digests(self):
        with patch.object(world, 'WORK', self.root), patch.object(world.subprocess, 'run',
                return_value=subprocess.CompletedProcess([], 0)):
            dst = self.root / 'real-image'
            dst.mkdir()
            for defect in ('missing module', 'other linked digest', 'other packaged digest'):
                binding = self.compare()
                if defect == 'missing module': binding['modules'].pop('mt76.ko')
                elif defect == 'other linked digest': binding['modules']['mt7996e.ko']['linked_sha256'] = 'b'*64
                else: binding['modules']['mt7996e.ko']['actual_packaged_sha256'] = 'b'*64
                (dst / 'result.json').write_text(json.dumps(dict(passed=True, pinned_module_bytes_verified=True,
                    source_lock_sha256=self.linked['source_lock_sha256'], packaged_module_provenance=binding,
                    selected_modules={n: {'sha256': h} for n, h in self.packaged.items()})))
                with self.subTest(defect=defect), self.assertRaises(ValueError):
                    world.verify_world_image('real', self.linked['source_lock_sha256'], self.linked)

    def test_image_cli_refuses_optimized_verification_before_creating_output(self):
        result = subprocess.run([sys.executable, '-B', '-O', image.__file__, '--module-receipt', 'not-read',
                                 '--expected-producer-sha256', '0'*64], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn('Python assertions enabled', result.stderr)

    def test_world_never_reads_an_old_result_after_verifier_failure(self):
        with patch.object(world.subprocess, 'run', return_value=subprocess.CompletedProcess([], 1)):
            with self.assertRaisesRegex(RuntimeError, 'verifier exited 1'):
                world.verify_world_image('not-read', self.linked['source_lock_sha256'], self.linked)
