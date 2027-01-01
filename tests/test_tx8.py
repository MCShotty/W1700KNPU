"""Portable controls for candidate selection, version binding and PPE input policy."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import tx8_candidate
import verify_merged_image


class CandidateTests(unittest.TestCase):
    def copy_inputs(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for name in ('tx8.json', 'tx8-r6.json', *('tx8/' + name for name, _ in tx8_candidate.R6_PATCHES),
                     'source-lock.json',
                     'patches/openwrt.patch', 'build.config', 'tx8/' + tx8_candidate.PROVIDER,
                     *('tx8/' + name for name, _ in tx8_candidate.R6_INPUTS)):
            target = root / 'firmware' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / 'firmware' / name, target)
        shutil.copytree(ROOT / 'firmware/overlay', root / 'firmware/overlay')
        return root

    def test_selects_consistent_revision_and_firmware(self):
        root = self.copy_inputs()
        parent = (root / 'firmware/source-lock.json').read_bytes()
        spec = tx8_candidate.candidate(root)
        tx8_candidate.select(root)
        lock = json.loads((root / 'firmware/source-lock.json').read_bytes())
        self.assertEqual(lock['parent_source_lock'], hashlib.sha256(parent).hexdigest())
        self.assertFalse(lock['production_selected'] or lock['physical'])
        self.assertEqual(lock['checked_npu_pair'], spec['checked_npu_pair'])
        self.assertNotEqual(lock['checked_npu_pair'], json.loads(parent)['checked_npu_pair'])
        self.assertEqual(lock['checked_npu_first_start'], 'tx8')
        self.assertIn('$(PKG_RELEASE)-r5', (root / 'firmware/patches/openwrt.patch').read_text())
        self.assertIn(f'CONFIG_VERSION_CODE="{spec["version"]}"',
                      (root / 'firmware/build.config').read_text())
        recipe = root / 'package/kernel/mt76/Makefile'
        recipe.parent.mkdir(parents=True)
        recipe.write_text(f"PKG_SOURCE_DATE:=2026-10-28\nPKG_SOURCE_VERSION:={lock['mt76']}\n")
        files = {r['path']: r for r in lock['openwrt']['changed_files']}
        files['package/kernel/mt76/Makefile']['sha256'] = verify_merged_image.sha(recipe)
        self.assertEqual(verify_merged_image.image_versions(root, root, lock)[1], spec['version'])
        with self.assertRaisesRegex(ValueError, 'parent'):
            tx8_candidate.select(root)

    def test_r6_is_separate_and_cannot_select_r5(self):
        root = self.copy_inputs()
        r5 = tx8_candidate.candidate(root)
        r6 = tx8_candidate.candidate(root, 'r6')
        self.assertNotEqual(r5['checked_npu_pair'], r6['checked_npu_pair'])
        tx8_candidate.select(root, 'r6')
        lock = json.loads((root / 'firmware/source-lock.json').read_bytes())
        self.assertEqual(tx8_candidate.selected_revision(lock), 'r6')
        self.assertEqual(lock['checked_npu_pair'], r6['checked_npu_pair'])
        self.assertFalse(lock['production_selected'] or lock['physical'])
        files = {r['path']: r['sha256'] for r in lock['openwrt']['changed_files']}
        for name, key in tx8_candidate.R6_PATCHES:
            relative = tx8_candidate.overlay_path(name)
            self.assertEqual(files[relative], r6[key])
            data = (root / 'firmware/overlay/openwrt' / relative).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(), r6[key])
        self.assertEqual(files[tx8_candidate.MT76], r6['mt76_recipe_sha256'])
        self.assertEqual(files[tx8_candidate.RECIPE], r6['recipe_sha256'])
        patch = (root / 'firmware/patches/openwrt.patch').read_text()
        self.assertIn('$(PKG_RELEASE)-r6', patch)
        self.assertIn('+PKG_RELEASE:=18\n', patch)
        self.assertIn(' PKG_NAME:=ucode\n-PKG_RELEASE:=2\n+PKG_RELEASE:=3\n', patch)
        self.assertIn('# CONFIG_PACKAGE_udbg is not set\n', (root / 'firmware/build.config').read_text())
        self.assertEqual(lock['upstream_branch'], 'main')
        self.assertEqual((lock['kernel'], lock['mt76']), (r6['kernel'], r6['mt76']))
        self.assertEqual(lock['openwrt']['base'], lock['official_openwrt_integrated'])
        self.assertEqual(lock['carrier_sources']['commit'], r6['carrier'])
        self.assertNotEqual(lock['openwrt']['base'], r6['carrier'])
        self.assertIn('CONFIG_PACKAGE_kmod-nft-bridge=y', (root / 'firmware/build.config').read_text())
        self.assertEqual(len(files), len(lock['openwrt']['changed_files']))
        overlay = root / 'firmware/overlay/openwrt'
        for item in json.loads((root / 'firmware/tx8' / tx8_candidate.MAINLINE).read_bytes())['replace_overlay']:
            self.assertNotIn(item, files)
            self.assertFalse((overlay / item).exists())
        del lock['tx8_revision']
        with self.assertRaisesRegex(ValueError, 'revision'):
            tx8_candidate.selected_revision(lock)
        with self.assertRaisesRegex(ValueError, 'Unknown'):
            tx8_candidate.read_spec(root, 'r99')

    def test_mainline_inputs_and_parent_overlay_are_bound(self):
        for name in (tx8_candidate.CONFIG, tx8_candidate.OPENWRT, tx8_candidate.LUCI, tx8_candidate.MAINLINE):
            root = self.copy_inputs()
            (root / 'firmware/tx8' / name).write_text('stale')
            with self.assertRaisesRegex(ValueError, 'candidate lock'):
                tx8_candidate.select(root, 'r6')
        root = self.copy_inputs()
        old = next((root / 'firmware/overlay/openwrt/package/kernel/mt76/patches').glob('900-*'))
        old.write_text('local edit')
        with self.assertRaisesRegex(ValueError, 'TX7 overlay'):
            tx8_candidate.select(root, 'r6')
        self.assertEqual(old.read_text(), 'local edit')

    def test_carrier_import_cannot_overwrite_or_escape(self):
        import prepare_build
        root = self.copy_inputs()
        subprocess.run(['git', 'init', '-q', root], check=True)
        path = root / 'package/board'
        path.parent.mkdir()
        path.write_bytes(b'original')
        subprocess.run(['git', 'add', 'package/board'], cwd=root, check=True)
        subprocess.run(['git', '-c', 'user.email=test@example.invalid', '-c', 'user.name=Fixture',
                        '-c', 'commit.gpgsign=false', 'commit', '-qm', 'fixture'], cwd=root, check=True)
        commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
        entry = dict(path='package/board', mode='0o644', sha256=hashlib.sha256(b'original').hexdigest())
        source = dict(commit=commit, files=[entry])
        path.write_bytes(b'existing')
        with self.assertRaises(FileExistsError):
            prepare_build.import_carrier(root, source)
        self.assertEqual(path.read_bytes(), b'existing')
        path.unlink()
        with self.assertRaisesRegex(ValueError, 'hash mismatch'):
            prepare_build.import_carrier(root, source | dict(files=[entry | dict(sha256='0' * 64)]))
        self.assertFalse(path.exists())
        for bad in ('package/../board', 'package/../../board', '.git/config', '/package/board'):
            with self.assertRaisesRegex(ValueError, 'path or mode'):
                prepare_build.import_carrier(root, source | dict(files=[entry | dict(path=bad)]))
        prepare_build.import_carrier(root, source)
        self.assertEqual(path.read_bytes(), b'original')
        self.assertEqual(path.stat().st_mode & 0o777, 0o644)

    def test_r6_package_versions_and_wireless_modules(self):
        root = self.copy_inputs()
        (root / 'firmware/tx8' / tx8_candidate.RELEASES).write_text('wrong')
        with self.assertRaisesRegex(ValueError, 'package release'):
            tx8_candidate.select(root, 'r6')
        root = self.copy_inputs()
        (root / 'firmware/tx8' / tx8_candidate.FLOWSENSE).write_text('wrong')
        with self.assertRaisesRegex(ValueError, 'FlowSense'):
            tx8_candidate.select(root, 'r6')
        for name in ('mac80211.ko', 'cfg80211.ko'):
            for tag in ([], ['w1700k_mlo=v1'], ['w1700k_mlo=v2'], ['w1700k_mlo=v3'] * 2):
                with self.assertRaisesRegex(ValueError, 'radio revision'):
                    verify_merged_image.verify_radio_revision(name, tag, 'abc-tx8-r6')
            verify_merged_image.verify_radio_revision(name, ['w1700k_mlo=v3'], 'abc-tx8-r6')

    def test_r6_base_files_version_and_install_constraint(self):
        spec = tx8_candidate.read_spec(ROOT, 'r6')
        patch = tx8_candidate.mainline_inputs(ROOT, spec)[tx8_candidate.RELEASES].decode()
        recipe = patch.split('+++ b/package/base-files/Makefile\n', 1)[1].split('--- a/', 1)[0]
        self.assertIn('+  VERSION:=$(BASE_FILES_APK_VERSION)\n', recipe)
        self.assertIn('+\techo $(BASE_FILES_APK_VERSION) >$(STAGING_DIR)/base-files.version', recipe)
        rules = [line[1:] for line in recipe.splitlines() if line.startswith('+BASE_FILES_')]
        self.assertEqual(len(rules), 2)
        script = '\n'.join([*rules, 'all:', "\t@echo '$(BASE_FILES_APK_VERSION)'", ''])
        main = json.loads((ROOT / 'firmware/tx8' / tx8_candidate.MAINLINE).read_bytes())
        revision = spec['version']
        commit = main['openwrt'][:10]
        for count in ('0', '1', '1234', '270101.00001'):
            for label, suffix in ((revision, '-r6'), ('r12345-' + commit, '')):
                with self.subTest(count=count, label=label):
                    value = subprocess.check_output(
                        ['make', '--no-print-directory', '-sf', '-', 'REVISION=' + label,
                         'PKG_RELEASE=' + count], input=script, text=True).strip()
                    self.assertEqual(value, count + '~' + commit + suffix)
                    if suffix:
                        verify_merged_image.verify_r6_base_files(revision, value, index=count == '0')
        for bad in ('', '1~r6', '1~' + commit, '0~' + commit + '-r6',
                    '1~' + commit + '-r5', '1~' + commit[:-1] + '-r6', '1~nothex-r6'):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, 'base-files'):
                verify_merged_image.verify_r6_base_files(revision, bad)
        with self.assertRaisesRegex(ValueError, 'base-files'):
            verify_merged_image.verify_r6_base_files(revision, '1~' + commit + '-r6', index=True)

    def test_r6_image_rejects_stale_packages_even_with_matching_abi(self):
        root = self.copy_inputs()
        kernel = '6.18.71'
        commit = '12345678' + 'a' * 32
        git = f'PKG_SOURCE_DATE:=2026-12-17\nPKG_SOURCE_VERSION:={commit}\n'
        git_pkg = '2026.12.17~12345678'
        packages = {'airoha-en7581-mt7996-npu-firmware': '20261124_p7-r6'}
        for name in ('airoha-eth', 'airoha-npu', 'dsa-mt7530', 'dsa-mt7530-mmio',
                     'nf-flow', 'nft-bridge', 'nft-offload'):
            packages['kmod-' + name] = kernel + '-r1'
        for directory, release, definition, version, names in (
            ('kernel/mt76', 18, git, kernel + '.' + git_pkg,
             ('kmod-mt76-core', 'kmod-mt76-connac', 'kmod-mt7996e',
              'kmod-mt7996-firmware', 'kmod-mt7996-firmware-common')),
            ('kernel/mac80211', 27, 'PKG_SOURCE_VERSION:=7.2\n', kernel + '.7.2',
             ('kmod-cfg80211', 'kmod-mac80211')),
            ('network/config/wifi-scripts', 15, 'PKG_VERSION:=1.0\n', '1.0', ('wifi-scripts',)),
            ('network/config/firewall4', 3, git, git_pkg, ('firewall4',)),
            ('network/services/hostapd', 8, git, git_pkg, ('wpad-openssl', 'hostapd-common')),
            ('utils/ucode', 3, git, git_pkg, ('ucode', 'ucode-mod-nl80211')),
            ('luci-app-airoha-flowsense', 8, 'PKG_VERSION:=1.1.9\n', '1.1.9',
             ('luci-app-airoha-flowsense',)),
        ):
            recipe = root / 'package' / directory / 'Makefile'
            recipe.parent.mkdir(parents=True)
            recipe.write_text(definition + f'PKG_RELEASE:={release}\n')
            packages.update(dict.fromkeys(names, f'{version}-r{release}'))
        indexed = {}
        for name, value in packages.items():
            version = value.replace(kernel, '<LINUX_VERSION>').replace('~12345678', '~' + commit)
            indexed[name] = version.replace('<LINUX_VERSION>-r1', '<LINUX_VERSION>-r')
        for index, table in ((False, packages), (True, indexed)):
            verify_merged_image.verify_r6_package_releases(root, table, kernel, index=index)
            for name, correct in table.items():
                for value in ('', correct + '0', 'old-r' + correct.rsplit('-r', 1)[1]):
                    with self.subTest(package=name, value=value, index=index), self.assertRaisesRegex(ValueError, name):
                        verify_merged_image.verify_r6_package_releases(
                            root, table | {name: value}, kernel, index=index)
            for name, value in (
                ('kmod-mt7996e', table['kmod-mt7996e'].replace('~12345678', '~abcabcab')),
                ('wpad-openssl', table['wpad-openssl'].replace('12.17', '12.16')),
                ('ucode', (packages if index else indexed)['ucode']),
                ('kmod-cfg80211', (packages if index else indexed)['kmod-cfg80211']),
            ):
                with self.assertRaisesRegex(ValueError, name):
                    verify_merged_image.verify_r6_package_releases(
                        root, table | {name: value}, kernel, index=index)
        with recipe.open('a') as stream:
            stream.write('PKG_RELEASE:=8\n')
        with self.assertRaisesRegex(ValueError, 'Ambiguous'):
            verify_merged_image.verify_r6_package_releases(root, packages, kernel)

    @unittest.skipUnless(shutil.which('clang'), 'requires clang for an ARM64 ELF fixture')
    def test_verifier_reads_mlo_tag_from_modinfo(self):
        root = self.copy_inputs()
        # Exercise the on-disk metadata filter before the revision check.
        src = b'''__attribute__((section(".modinfo"), used))
const char metadata[] = "vermagic=6.18.64 SMP mod_unload aarch64\\0"
                        "w1700k_mlo=v3\\0w1700k_tx8=r6\\0"
                        "w1700k_roles=v2\\0w1700k_latency=v5\\0w1700k_wmm=guard-v1\\0w1700k_counters=v1";'''
        fixture = root / 'mt7996e.ko'
        subprocess.run(['clang', '--target=aarch64-linux-gnu', '-x', 'c', '-c', '-', '-o', fixture],
                       input=src, check=True)
        with mock.patch.object(verify_merged_image, 'ROOT', root):
            mod, _, _ = verify_merged_image.module(fixture, '6.18.64')
        self.assertIn('w1700k_mlo=v3', mod['info'])
        self.assertIn('w1700k_roles=v2', mod['info'])
        self.assertIn('w1700k_latency=v5', mod['info'])
        verify_merged_image.verify_radio_revision(fixture.name, mod['info'], 'test-tx8-r6')

    def test_r6_wifi_payload_rejects_old_or_missing_scripts(self):
        root = self.copy_inputs()
        build = root / 'build'
        for name, folder in verify_merged_image.R6_WIFI_SCRIPTS.items():
            src = build / 'package/network/config/wifi-scripts' / folder / name
            src.parent.mkdir(parents=True, exist_ok=True)
            src.write_text(name)
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(name)
        verify_merged_image.verify_r6_wifi_scripts(root, build)
        for name in verify_merged_image.R6_WIFI_SCRIPTS:
            with self.subTest(name=name):
                path = root / name
                path.write_text('old')
                with self.assertRaisesRegex(ValueError, 'Wi-Fi script'):
                    verify_merged_image.verify_r6_wifi_scripts(root, build)
                path.unlink()
                with self.assertRaisesRegex(ValueError, 'Wi-Fi script'):
                    verify_merged_image.verify_r6_wifi_scripts(root, build)
                path.write_text(name)

    def test_r6_firewall_defaults_and_wpad_binding(self):
        root = self.copy_inputs()
        (root / 'etc/config').mkdir(parents=True)
        (root / 'usr/sbin').mkdir(parents=True)
        wpad = root / 'usr/sbin/wpad'
        wpad.write_bytes(b'w1700k-nstr-v3')
        config = root / 'etc/config/firewall'
        base = ('config defaults\n\toption syn_flood\t1\n\toption input\t\tREJECT\n'
                '\toption output\t\tACCEPT\n\toption forward\t\tREJECT\n')
        config.write_text(base)
        patch = root / 'firmware/tx8' / tx8_candidate.FIREWALL
        subprocess.run(['patch', '-s', '-p2', '--fuzz=0', '-i', patch], cwd=root, check=True)
        valid = config.read_text()
        verify_merged_image.verify_r6_defaults(root)
        for bad in (base, valid.replace('offloading_bridge\t1', 'offloading_bridge\t0'),
                    valid.replace('offloading_hw\t1', 'offloading_hw\t0'),
                    valid.replace('offloading\t1', 'offloading\t0'),
                    valid + ' option flow_offloading 0\n', valid.replace('defaults', 'zone')):
            config.write_text(bad)
            with self.assertRaisesRegex(ValueError, 'offload'):
                verify_merged_image.verify_r6_defaults(root)
        config.write_text(valid)
        wpad.write_bytes(b'previous wpad')
        with self.assertRaisesRegex(ValueError, 'wpad'):
            verify_merged_image.verify_r6_defaults(root)

    def test_g2_allocation_qualification_and_legacy_controls(self):
        tool = ROOT / 'tests/npu/tx8/triband/counter_driver.py'
        result = json.loads(subprocess.check_output([sys.executable, tool]))
        checks = result['g2_direct']
        self.assertEqual(checks['usable_per_bank'], 126)
        self.assertEqual(checks['release_and_reuse'], 252)
        self.assertEqual(checks['simultaneous'], 182 + 252)
        self.assertEqual(checks['reference_tags'], [1, 66, 63, 64, 126])
        for flag in ('alias_faults_rejected', 'stale_owner_rejected',
                     'stop_requires_requalification'):
            self.assertTrue(checks[flag])
        self.assertTrue(result['g2']['tc_excluded'])
        self.assertTrue(result['probe_excluded_from_tc'])

    def test_cdm4_location_and_key_recover_every_valid_hash(self):
        # Compile the actual host ABI. For each possible local selector, the
        # physical set, selector and key must recover one unique FOE number.
        source = r"""
#include <assert.h>
#include "airoha_tx8_cdm4.h"

int main(void)
{
    unsigned int hash, place;
    const unsigned int route = (127u << 16) | 0xffe;

    for (hash = 0; hash < TX8_DL_HASHES; hash++) {
        for (place = 0; place < TX8_DL_SPILL; place++) {
            unsigned int first = place ? tx8_dl_alternate(hash, place) : tx8_dl_bucket(hash);
            unsigned int key = tx8_dl_key(hash, route, place);
            unsigned int quotient = key & 255;
            unsigned int selector = (key >> 8) & 15;
            unsigned int mix = selector ? (13 * selector) ^ (quotient >> 1)
                                        : quotient ^ (quotient << 3);
            if (selector > TX8_DL_SECONDARY)
                mix = 9 * (selector - TX8_DL_SECONDARY);
            unsigned int low = ((first / TX8_DL_WAYS) ^ mix) & 127;

            if (!selector)
                low ^= low >> 4;

            assert(first % 4 == 0 && first + 4 <= TX8_DL_SLOTS);
            assert(selector == place && key >> 24 == 127 && ((key >> 12) & 4095) == 0xffe);
            assert(((quotient << 7) | low) == hash);
        }

        for (unsigned int slot = 0; slot < TX8_DL_SLOTS; slot++) {
            unsigned int tag = tx8_dl_entry(hash, slot);
            unsigned int prefix = (hash << 16) | 0x8000;

            assert((tag ^ prefix) == slot);
            assert((tag ^ prefix ^ 0x10000) >= TX8_DL_SLOTS);
        }
    }
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            exe = Path(directory) / 'check'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Werror', '-I', ROOT / 'firmware/tx8',
                            '-x', 'c', '-', '-o', exe], input=source, text=True, check=True)
            subprocess.run([exe], check=True)

    def test_mixed_modules_and_changed_radio_patch_are_rejected(self):
        for name, _ in tx8_candidate.R6_PATCHES:
            root = self.copy_inputs()
            (root / 'firmware/tx8' / name).write_text('stale')
            with self.assertRaisesRegex(ValueError, 'radio or PPE patch'):
                tx8_candidate.select(root, 'r6')
        current = ['w1700k_ppe=qdma-v10']
        previous = [[f'w1700k_ppe=qdma-v{v}'] for v in range(1, 10)]
        verify_merged_image.verify_radio_revision('airoha-eth.ko', current, 'abc-tx8-r6')
        for tag in ([], *previous, ['w1700k_ppe=bad'], current * 2):
            with self.assertRaisesRegex(ValueError, 'PPE revision'):
                verify_merged_image.verify_radio_revision('airoha-eth.ko', tag, 'abc-tx8-r6')
        for name in ('mt76.ko', 'mt76-connac-lib.ko', 'mt7996e.ko'):
            tag = ['w1700k_tx8=r6', 'w1700k_mlo=v3']
            if name == 'mt7996e.ko':
                with self.assertRaisesRegex(ValueError, 'radio revision'):
                    verify_merged_image.verify_radio_revision(name, tag, 'abc-tx8-r6')
                tag.append('w1700k_wmm=guard-v1')
                with self.assertRaisesRegex(ValueError, 'radio revision'):
                    verify_merged_image.verify_radio_revision(name, tag, 'abc-tx8-r6')
                tag.append('w1700k_counters=v1')
                with self.assertRaisesRegex(ValueError, 'radio revision'):
                    verify_merged_image.verify_radio_revision(name, tag, 'abc-tx8-r6')
                tag.append('w1700k_roles=v2')
            if name != 'mt76-connac-lib.ko':
                with self.assertRaisesRegex(ValueError, 'radio revision'):
                    verify_merged_image.verify_radio_revision(name, tag, 'abc-tx8-r6')
                for old in ('v2', 'v3', 'v4'):
                    with self.assertRaisesRegex(ValueError, 'radio revision'):
                        verify_merged_image.verify_radio_revision(name, [*tag, 'w1700k_latency=' + old], 'abc-tx8-r6')
                tag.append('w1700k_latency=v5')
            verify_merged_image.verify_radio_revision(name, tag, 'abc-tx8-r6')
            verify_merged_image.verify_radio_revision(name, [], 'abc-tx8-r5')
            for info, version in ((tag, 'abc-tx7'), (tag, 'abc-tx8-r5'),
                                  ([], 'abc-tx8-r6'), (tag * 2, 'abc-tx8-r6')):
                with self.assertRaisesRegex(ValueError, 'radio revision'):
                    verify_merged_image.verify_radio_revision(name, info, version)

    def test_provider_cannot_drift(self):
        root = self.copy_inputs()
        (root / 'firmware/tx8' / tx8_candidate.PROVIDER).write_text('wrong')
        with self.assertRaisesRegex(ValueError, 'provider patch'):
            tx8_candidate.select(root)

    def test_wrong_parent_and_changed_config_are_refused(self):
        root = self.copy_inputs()
        (root / 'firmware/source-lock.json').write_text('{}')
        with self.assertRaisesRegex(ValueError, 'parent'):
            tx8_candidate.select(root)
        root = self.copy_inputs()
        with (root / 'firmware/build.config').open('a') as f:
            f.write('CONFIG_UNEXPECTED=y\n')
        with self.assertRaisesRegex(ValueError, 'config'):
            tx8_candidate.select(root)


class MailboxTests(unittest.TestCase):
    def test_meter_counts_mixed_width_instructions_on_repeat_entry(self):
        import unicorn
        from unicorn import riscv_const as rv
        from npu.tx8.meter import Meter

        cpu = unicorn.Uc(unicorn.UC_ARCH_RISCV, unicorn.UC_MODE_RISCV32)
        base = 0x84000000
        cpu.mem_map(base, 4096)
        # c.nop, addi t0,zero,1, c.nop, ret
        cpu.mem_write(base, bytes.fromhex('0100 93021000 0100 67800000'))
        cpu.reg_write(rv.UC_RISCV_REG_RA, base + 0x100)
        with tempfile.TemporaryDirectory() as tmp:
            meter = Meter(cpu, Path(tmp))
            try:
                for expected in (4, 8):
                    cpu.emu_start(base, base + 0x100)
                    self.assertEqual(meter.read(), expected)
            finally:
                meter.close()

    def test_exact_length_flag_address_and_payload(self):
        program = r"""
#include <assert.h>
#include "ppe-command.h"

int main(void) {
    struct npu_bootstrap boot = {.magic = NPU_BOOTSTRAP_MAGIC};
    const uint32_t base = 0x83000000u;
    boot.plan.region[NPU_BOOT_REQUEST] = (struct npu_bootstrap_range){base, 256};
    for (unsigned flags = 0; flags < 65536; flags++)
        assert(npu_ppe_transport(&boot, base, 28, flags) == (flags == 0x2801u));
    for (unsigned size = 0; size <= 256; size++)
        assert(npu_ppe_transport(&boot, base, size, 0x2801) == (size == 28));
    assert(!npu_ppe_transport(&boot, base + 4, 28, 0x2801));
    assert(!npu_ppe_transport(&boot, base ^ 0xc0000000u, 28, 0x2801));
    boot.inflight = 1;
    assert(!npu_ppe_transport(&boot, base, 28, 0x2801));
    boot.failed = 1;
    boot.inflight = 0;
    assert(!npu_ppe_transport(&boot, base, 28, 0x2801));
    struct npu_ppe_command init = {.type=1, .selector=1, .ppe_type=3, .wan_mode=1};
    struct npu_ppe_command stop = {.type=1, .selector=2};
    assert(npu_ppe_valid(&init) && npu_ppe_valid(&stop));
    for (unsigned byte=0; byte<28; byte++) {
        struct npu_ppe_command x=init, y=stop;
        ((unsigned char *)&x)[byte] ^= 1;
        ((unsigned char *)&y)[byte] ^= 1;
        assert(!npu_ppe_valid(&x) && !npu_ppe_valid(&y));
    }
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / 'ppe'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Werror', '-I', ROOT / 'firmware/npu',
                            '-x', 'c', '-', '-o', binary], input=program, text=True, check=True)
            subprocess.run([binary], check=True)


if __name__ == '__main__':
    unittest.main()
