"""Selected-package inventory covers ABI aliases, configuration switches and module ownership."""
from pathlib import Path
import sys
import unittest

HERE=Path(__file__).resolve().parents[1]/'research/checkpoints/2026-12-03-tx4-world'
sys.path.insert(0,str(HERE))
import roster


class PackageAudit(unittest.TestCase):
    db='P:libfoo2\nV:2-r1\np:libfoo=2\nF:lib/modules/6.18.64\nR:foo.ko\n\nP:kernel\nV:6.18.64-r1\n'

    def test_selection_resolves_abi_names_but_not_config_switches(self):
        names,switches=roster.selected('CONFIG_PACKAGE_libfoo=y\nCONFIG_PACKAGE_'+roster.UBOOT+'=y\nCONFIG_PACKAGE_DEBUG=y\n',
                                      'Package: libfoo\nPackage: '+roster.UBOOT+'\n')
        versions,aliases,owners=roster.database(self.db,'6.18.64')
        self.assertEqual(roster.match_roster(names,versions,aliases),{'libfoo':'libfoo2'})
        self.assertEqual(switches,{'DEBUG'})
        self.assertEqual(owners,{'foo.ko':'libfoo2'})

    def test_uninstalled_ambiguous_or_multiply_owned_fails(self):
        v,p,_=roster.database(self.db,'6.18.64')
        for alias in ({},{'libfoo':{'libfoo2','libfoo3'}}):
            with self.assertRaisesRegex(ValueError,'ambiguous'):roster.match_roster({'libfoo'},v,alias)
        with self.assertRaisesRegex(ValueError,'Two APK owners'):
            roster.database(self.db+'F:lib/modules/6.18.64\nR:foo.ko\n','6.18.64')
        with self.assertRaisesRegex(ValueError,'outside selected'):
            roster.database(self.db,'6.18.52')

    def test_manifest_identity_is_not_just_a_package_name(self):
        self.assertEqual(roster.manifest_rows('kernel - 6.18.64-r1\n'),{'kernel':'6.18.64-r1'})
        for raw in ('kernel\n','kernel - 1\nkernel - 2\n','kernel - \n',''):
            with self.assertRaises(ValueError):roster.manifest_rows(raw)
