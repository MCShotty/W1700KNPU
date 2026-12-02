"""Acceptance and refusal cases for the cross-kernel module link checkpoint."""
import json
import hashlib
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] /
    'research/checkpoints/2026-12-02-npu-module-build'))
import wireless_build as wifi


class Exports(unittest.TestCase):
    def setUp(self):
        td = TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.tables = [self.root / 'kernel.symvers', self.root / 'backports.symvers', self.root / 'radio.symvers']
        self.edges = sorted(wifi.link.NEW_EDGES)
        self.tables[0].write_text(''.join(f'0x00000000\t{s}\tdrivers/net/airoha_npu\tEXPORT_SYMBOL_GPL\t\n'
                                          for s in self.edges))
        self.tables[1].write_text('0x00000000\twlan_rx\tnet/mac80211/mac80211\tEXPORT_SYMBOL\t\n')
        self.tables[2].write_text('')
        self.paths = [self.root / n for n in ('airoha_npu.ko', 'airoha-eth.ko', *wifi.RADIOS, *wifi.BACKPORTS)]
        self.rows = {p.stem: dict(vermagic='6.18.64 SMP', imports=[], exports=[]) for p in self.paths}
        self.rows['mt76']['imports'] = self.edges + ['wlan_rx']
        self.rows['airoha_npu']['exports'] = self.edges.copy()
        self.rows['mac80211']['exports'] = ['wlan_rx']
        elf = patch.object(wifi, 'module', side_effect=lambda p: self.rows[p.stem])
        elf.start()
        self.addCleanup(elf.stop)

    def check(self):
        return wifi.check_symbols(self.paths, self.tables, '6.18.64')

    def test_complete_roster(self):
        self.assertEqual(set(self.check()), set(self.rows))

    def test_foreign_kernel_release(self):
        for row in self.rows.values():
            row['vermagic'] = '6.18.52 SMP'
        with self.assertRaisesRegex(ValueError, 'vermagic'):
            self.check()

    def test_mismatching_abi_even_with_same_release(self):
        self.rows['mt7996e']['vermagic'] += ' modversions'
        with self.assertRaisesRegex(ValueError, 'vermagic'):
            self.check()

    def test_dependency_outside_provider(self):
        self.rows['mt7996e']['imports'].append('missing_hwmon_callback')
        with self.assertRaisesRegex(ValueError, 'missing_hwmon_callback'):
            self.check()

    def test_wrong_export_owner(self):
        self.tables[0].write_text(self.tables[0].read_text().replace('drivers/net/airoha_npu', 'vmlinux'))
        with self.assertRaisesRegex(ValueError, 'owner'):
            self.check()

    def test_missing_wifi_user_of_owner_api(self):
        self.rows['mt76']['imports'].remove(self.edges[0])
        with self.assertRaisesRegex(ValueError, 'ownership edge'):
            self.check()

    def test_missing_and_duplicate_roster(self):
        self.paths[-1] = self.paths[0]
        with self.assertRaisesRegex(ValueError, 'roster'):
            self.check()

    def test_duplicate_export_even_from_other_table(self):
        self.tables[2].write_text(self.tables[1].read_text())
        with self.assertRaisesRegex(ValueError, 'duplicate export'):
            self.check()


class Parent(unittest.TestCase):
    def test_explicit_historical_lock_must_match_the_input_pin(self):
        archived = b'{"kernel":"6.18.64"}'
        pin = hashlib.sha256(archived).hexdigest()
        commit = 'a' * 40
        with TemporaryDirectory() as td, patch.object(wifi, 'ROOT', Path(td)), \
                patch.object(wifi.subprocess, 'check_output', return_value=archived) as git:
            (Path(td) / 'firmware').mkdir()
            (Path(td) / 'firmware/source-lock.json').write_text('{"kernel":"newer"}')
            with self.assertRaisesRegex(ValueError, 'source lock'):
                wifi.bound_lock(pin)
            with self.assertRaisesRegex(ValueError, 'immutable'):
                wifi.bound_lock(pin, 'main')
            git.assert_not_called()
            self.assertEqual(wifi.bound_lock(pin, commit), {'kernel':'6.18.64'})
            git.assert_called_once_with(['git', '-C', Path(td), 'show', commit + ':firmware/source-lock.json'])
            with self.assertRaisesRegex(ValueError, 'source lock'):
                wifi.bound_lock('0' * 64, commit)

    def test_requires_actual_kernel_bytes_not_just_matching_label(self):
        with TemporaryDirectory() as td, patch.object(wifi, 'ROOT', Path(td)), \
                patch.object(wifi.link, 'SCRATCH', Path(td) / 'scratch'):
            root = Path(td)
            folder = root / 'scratch/test-kernel'
            obj = folder / 'kbuild'
            (obj / wifi.DRIVER).mkdir(parents=True)
            (root / 'firmware').mkdir()
            lock = root / 'firmware/source-lock.json'
            lock.write_text('{"kernel":"6.18.64"}')
            (obj / '.config').write_text('config')
            outputs = {}
            for name in ('vmlinux', 'Module.symvers', 'modules.order',
                         *(str(wifi.DRIVER / n) for n in ('airoha_npu.ko', 'airoha-eth.ko'))):
                (obj / name).write_text(name)
                outputs[name] = wifi.digest(obj / name)
            inputs = folder / 'inputs.json'
            inputs.write_text(json.dumps(dict(source_lock_sha256=wifi.digest(lock),
                                              config_sha256=wifi.digest(obj / '.config'))))
            receipt = folder / 'kernel-result.json'
            receipt.write_text(json.dumps(dict(source_rechecked=True, inputs_sha256=wifi.digest(inputs),
                                               outputs=outputs)))
            pin = wifi.digest(receipt)
            input_pin = wifi.digest(inputs)
            self.assertEqual(wifi.parent('test-kernel', pin, input_pin)[0], obj)
            with self.assertRaisesRegex(ValueError, 'another input inventory'):
                wifi.parent('test-kernel', pin, 'a' * 64)
            (obj / 'Module.symvers').write_text('unrelated symbol set')
            with self.assertRaisesRegex(ValueError, 'actual linked files differ'):
                wifi.parent('test-kernel', pin, input_pin)
            with self.assertRaisesRegex(ValueError, 'digest mismatch'):
                wifi.parent('test-kernel', '0' * 64, input_pin)
