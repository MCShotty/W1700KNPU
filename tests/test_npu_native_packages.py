import hashlib
from copy import deepcopy
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'research/checkpoints/2026-12-02-current-module-link'))
import kmod_packages as pkgs
from verify_deployment import check_dry_order
from package_abi import abi_from_set
from apk_stage import check_payload_permissions

ABI = 'a' * 32
KERNEL = 'kernel (=6.18.64~' + ABI + '-r1)'


class PackageAdmission(unittest.TestCase):
    def test_archive_acls_are_checked_before_extraction(self):
        acl = lambda mode: dict(mode=mode,user='root',group='root')
        data = {'name':'device.ko','acl':acl(0o644)}
        entry = {'name':'40-driver','acl':acl(0o777),
                 'target':(bytes.fromhex('00a0')+b'../modules.d/40-driver').hex()}
        doc = {'paths':[{'acl':acl(0o755)}, {'name':'lib/modules','acl':acl(0o755),'files':[data]},
                        {'name':'etc/modules-boot.d','acl':acl(0o755),'files':[entry]}]}
        check_payload_permissions(doc)
        for directory, file_index, key, value in ((0,None,'mode',0o775), (1,0,'mode',0o664),
                (1,0,'mode',0o4755), (1,0,'user','nobody'), (2,0,'group','wheel')):
            bad = deepcopy(doc)
            row = bad['paths'][directory] if file_index is None else bad['paths'][directory]['files'][file_index]
            row['acl'][key] = value
            with self.assertRaisesRegex(ValueError,'permissions or owner'):
                check_payload_permissions(bad)
        bad = deepcopy(doc)
        bad['paths'][2]['files'][0]['target'] = (bytes.fromhex('00a0')+b'../modules.d/41-other').hex()
        with self.assertRaisesRegex(ValueError,'package link'):
            check_payload_permissions(bad)

    def test_openwrt_uses_sorted_enabled_config_lines_including_duplicates(self):
        raw = b'# CONFIG_OLD is not set\nCONFIG_Z=m\nCONFIG_I=16\nCONFIG_A=y\nCONFIG_A=y\n'
        expected = hashlib.md5(b'CONFIG_A=y\nCONFIG_A=y\nCONFIG_Z=m\n').hexdigest()
        self.assertEqual(abi_from_set(raw), expected)
        with self.assertRaises(ValueError):
            abi_from_set(b'# CONFIG_DISABLED is not set\n')

    def test_native_package_graph_keeps_runtime_only_dependencies(self):
        catalog = {'kmod-radio':dict(declared=KERNEL+', kmod-crypto, wireless-regdb'),
                   'kmod-crypto':dict(declared=KERNEL)}
        with patch.object(pkgs, 'PKG_ROOTS', ('kmod-radio',)):
            order, deps, ext = pkgs.package_plan(catalog, set(catalog)|{'wireless-regdb'}, '6.18.64', ABI)
            self.assertEqual(order, ['kmod-crypto','kmod-radio'])
            self.assertEqual(ext, ['wireless-regdb'])
            self.assertIn('kmod-crypto', deps['kmod-radio'])
            for selected in (set(catalog), {'kmod-radio','wireless-regdb'}):
                with self.assertRaises(ValueError):
                    pkgs.package_plan(catalog, selected, '6.18.64', ABI)

    def test_unknown_wrong_missing_or_ambiguous_kernel_dependency_is_rejected(self):
        for decl in (KERNEL.replace(ABI,'unknown'), KERNEL.replace('6.18.64','6.18.52'),
                     KERNEL+', '+KERNEL, 'kmod-x', KERNEL+', a|b'):
            with self.subTest(decl=decl), self.assertRaises(ValueError):
                pkgs.dependencies(decl, '6.18.64', ABI)

    def test_dry_resolver_must_list_exactly_the_real_predecessors(self):
        with TemporaryDirectory() as td:
            d=Path(td)
            for n in ('radio.ko','airoha-npu.ko','extra.ko'):
                (d/n).touch()
            modules={'radio':{'depends':['airoha_npu']},'airoha_npu':{'depends':[]}}
            good=[f'insmod {d}/airoha-npu.ko',f'insmod {d}/radio.ko']
            self.assertEqual(check_dry_order(good,d,'radio',modules),['airoha_npu','radio'])
            for bad in (good[::-1],good[:1],good+good[:1],[f'insmod {d}/extra.ko',*good],
                        ['install /bin/true',*good]):
                with self.subTest(lines=bad), self.assertRaises(ValueError):
                    check_dry_order(bad,d,'radio',modules)

    def test_radio_data_must_be_the_reviewed_upstream_files(self):
        with TemporaryDirectory() as td:
            root = Path(td)
            (root/'mt7996').mkdir()
            (root/'firmware/mt7996').mkdir(parents=True)
            header = root/'mt7996/mt7996.h'
            pieces = [('mt7996_'+str(i)+'.bin',k) for i,k in enumerate(pkgs.FW_MACROS)]
            header.write_text(''.join(f'#define {m} "mediatek/mt7996/{n}"\n' for n,m in pieces))
            paths = [header]
            for n,_ in pieces:
                f = root/'firmware/mt7996'/n
                f.write_bytes(n.encode())
                paths.append(f)
            table = root/'table'
            table.write_text(''.join(json.dumps([f.relative_to(root).as_posix(),dict(kind='file',
                mode=f.stat().st_mode & 0o777,sha256=pkgs.digest(f))])+'\n' for f in paths))
            pin = pkgs.digest(table)
            self.assertEqual(set(pkgs.radio_firmware(root,table,pin)), {n for n,_ in pieces})
            with self.assertRaises(ValueError):
                pkgs.radio_firmware(root,table,'0'*64)
            paths[-1].write_bytes(b'other firmware')
            with self.assertRaisesRegex(ValueError,'firmware input drift'):
                pkgs.radio_firmware(root,table,pin)
