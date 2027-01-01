"""A selected setting is only a package if OpenWrt indexed it."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "npu/tx8"))
from verify_port import package_selection


class PackageSelection(unittest.TestCase):
    def test_feature_flags_do_not_count_as_installed_packages(self):
        config = (
            "CONFIG_PACKAGE_base-files=y\n"
            "CONFIG_PACKAGE_MAC80211_DEBUGFS=y\n"
            "CONFIG_PACKAGE_knot-resolver_dnstap=y\n"
            "CONFIG_PACKAGE_kmod-mt76-core=y\n"
            "CONFIG_PACKAGE_disabled=m\n"
        )
        data = (
            "Package: base-files\nVersion: 0~dc90bac4ce-r6\n"
            "Package: kmod-mt76-core\nVersion: <LINUX_VERSION>.1-r18\n"
            "Package: disabled\nVersion: 1\n"
        )
        versions, options = package_selection(config, data)
        self.assertEqual(
            versions, {"base-files": "0~dc90bac4ce-r6", "kmod-mt76-core": "<LINUX_VERSION>.1-r18"}
        )
        self.assertEqual(options, ["MAC80211_DEBUGFS", "knot-resolver_dnstap"])

    def test_missing_and_duplicate_releases_fail(self):
        row = "Package: base-files\nVersion: 0~abc-r6\n"
        for data in ("Package: base-files\n", row + row, row + "Version: 0~def-r6\n"):
            with self.subTest(data=data), self.assertRaisesRegex(ValueError, "base-files"):
                package_selection("CONFIG_PACKAGE_base-files=y\n", data)
