"""Regression controls for assembling r6 from a restrictive checkout."""

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import prepare_build


class OverlayModes(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.source = self.root / "firmware/overlay/openwrt"
        self.dest = self.root / "build"
        self.dest.mkdir()
        rows = []
        for name, mode in (
            ("files/etc/network-check", 0o755),
            ("package/app/htdocs/view/services/test.js", 0o644),
            ("target/linux/airoha/an7581/base-files/usr/sbin/radio", 0o755),
            ("files/etc/private/example", 0o600),
        ):
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("fixture")
            path.chmod(0o600)
            rows.append(
                {"path": name, "mode": oct(mode), "sha256": hashlib.sha256(b"fixture").hexdigest()}
            )
        for path in self.source.rglob("*"):
            if path.is_dir():
                path.chmod(0o700)
        self.lock = {"openwrt": {"changed_files": rows}, "tx8_revision": "r6"}

    def prepare(self):
        # This fixture supplies a complete overlay. Leave carrier import
        # and the unrelated upstream Git patch out of the test.
        with patch.object(prepare_build, "ROOT", self.root), patch.object(prepare_build, "run"):
            prepare_build.apply("openwrt", self.dest, self.lock)

    def test_public_payload_can_be_traversed_without_changing_private_paths(self):
        self.prepare()
        for entry in self.lock["openwrt"]["changed_files"]:
            path = self.dest / entry["path"]
            self.assertEqual(path.stat().st_mode & 0o7777, int(entry["mode"], 8))
            self.assertEqual(path.read_text(), "fixture")
            if entry["mode"] != "0o600":
                for name in Path(entry["path"]).parents:
                    if name.parts:
                        self.assertEqual((self.dest / name).stat().st_mode & 0o7777, 0o755)
                        self.assertEqual((self.source / name).stat().st_mode & 0o7777, 0o700)
        self.assertEqual((self.dest / "files/etc/private").stat().st_mode & 0o7777, 0o700)

    def test_other_revisions_retain_original_directory_modes(self):
        del self.lock["tx8_revision"]
        self.prepare()
        self.assertEqual((self.dest / "files").stat().st_mode & 0o7777, 0o700)

    def test_directory_inventory_requires_real_output_directories(self):
        self.prepare()
        path = self.dest / "files/etc"
        path.rename(self.dest / "moved")
        for alias in (False, True):
            if alias:
                path.symlink_to(self.dest / "moved", target_is_directory=True)
            with self.subTest(alias=alias), self.assertRaisesRegex(ValueError, "directory"):
                prepare_build.r6_overlay_directories(self.source, self.dest, self.lock)
