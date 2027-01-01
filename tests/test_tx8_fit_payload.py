"""Checks for the optional local FIT-to-network-APK comparison."""

import gzip
import hashlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent / "npu/tx8"))
import check_offload_build as checks
import virt_guest

TOOLS = ("dtc", "mkimage", "dumpimage", "fdtget", "mksquashfs", "unsquashfs")


class NetworkPayload(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        self.apk = self.work / "unpacked"
        self.root = self.work / "installed"
        self.spec = {"kernel": "6.18.71", "version": "offline-tx8-r6"}
        self.modules = {"mt7996e": {}, "airoha-eth": {}}
        for name in checks.fit_files(self.spec["kernel"], self.modules):
            file = self.apk / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text("fixture " + name)
            if name.endswith(".ko"):
                self.modules[file.stem]["apk_module_sha256"] = hashlib.sha256(
                    file.read_bytes()
                ).hexdigest()
        self.rpc = "usr/libexec/rpcd/luci.airoha_flowsense"
        (self.apk / self.rpc).chmod(0o755)
        shutil.copytree(self.apk, self.root)
        (self.root / "etc/openwrt_version").write_text(self.spec["version"] + "\n")

    def compare(self):
        return checks.match_network_files(self.apk, self.root, self.spec, self.modules)

    def test_kbuild_bytes_remain_authoritative_during_world_install(self):
        linked = self.work / "mt76.ko"
        staged = self.work / "staging.ko"
        apk = self.work / "packed.ko"
        scratch = self.work / "expected.ko"
        linked.write_bytes(b"linked-debug")
        apk.write_bytes(b"linked")
        expected = checks.verify_port.digest(linked)

        def strip(cmd, *, check):
            self.assertTrue(check)
            self.assertEqual(cmd, ["objcopy", *checks.image.KMOD_OBJCOPY_ARGS, linked, scratch])
            scratch.write_bytes(linked.read_bytes().removesuffix(b"-debug"))

        def check():
            return checks.module_payload("objcopy", linked, staged, apk, scratch, expected)

        with patch.object(checks.subprocess, "run", side_effect=strip):
            # No transient copy and a matching copy are both valid.
            self.assertEqual(check(), checks.verify_port.digest(apk))
            staged.write_bytes(linked.read_bytes())
            self.assertEqual(check(), checks.verify_port.digest(apk))
            staged.write_bytes(b"stale")
            with self.assertRaisesRegex(ValueError, "staged Kbuild"):
                check()
            staged.unlink()
            staged.symlink_to(linked)
            with self.assertRaisesRegex(ValueError, "staged Kbuild"):
                check()
            staged.unlink()
            apk.write_bytes(b"stale")
            with self.assertRaisesRegex(ValueError, "stripped module"):
                check()
            apk.write_bytes(b"linked")
            staged.write_bytes(linked.read_bytes())
            linked.unlink()
            with self.assertRaisesRegex(ValueError, "Missing or changed"):
                check()
            linked.write_bytes(b"other")
            with self.assertRaisesRegex(ValueError, "Missing or changed"):
                check()
        linked.write_bytes(staged.read_bytes())

        def racing_strip(cmd, *, check):
            strip(cmd, check=check)
            linked.write_bytes(b"replaced")

        with (
            patch.object(checks.subprocess, "run", side_effect=racing_strip),
            self.assertRaisesRegex(ValueError, "during stripping"),
        ):
            check()

    def test_stale_network_bytes_rejected_under_same_release(self):
        files = self.compare()
        self.assertEqual(len(files), len(checks.NETWORK_PAYLOAD) + len(self.modules))
        for name in files:
            with self.subTest(path=name):
                path = self.root / name
                path.write_bytes(path.read_bytes() + b"stale")
                with self.assertRaisesRegex(ValueError, "bytes differ"):
                    self.compare()
                shutil.copy2(self.apk / name, path)
        # Two identical replacements must still disagree with the digest
        # recorded at the time of the stripped Kbuild comparison.
        module = "lib/modules/6.18.71/mt7996e.ko"
        for tree in (self.root, self.apk):
            (tree / module).write_bytes(b"changed after the check")
        with self.assertRaisesRegex(ValueError, "bytes differ"):
            self.compare()

    def test_rejects_wrong_revision_mode_and_aliases(self):
        path = self.root / self.rpc
        path.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "execute bits"):
            self.compare()
        path.unlink()
        with self.assertRaisesRegex(ValueError, "Missing"):
            self.compare()
        path.symlink_to(self.apk / self.rpc)
        with self.assertRaisesRegex(ValueError, "aliased"):
            self.compare()
        (self.root / "etc/openwrt_version").write_text("other-tx8-r6\n")
        with self.assertRaisesRegex(ValueError, "revision"):
            self.compare()

    def test_guest_inputs_stay_within_the_unpacked_packages(self):
        for name in ("/etc/openwrt_version", "../other", "-extract", ""):
            with (
                self.subTest(name=name),
                self.assertRaisesRegex(ValueError, "relative"),
                checks.network_rootfs(None, None, self.spec, [name]),
            ):
                self.fail("unexpected extraction")
        (self.apk / "escape").symlink_to(self.root / self.rpc)
        with self.assertRaises(ValueError):
            virt_guest.check_guest_files(None, self.apk, ["escape"])
        with self.assertRaisesRegex(ValueError, "No packaged"):
            virt_guest.check_guest_files(None, self.apk, [])

    def test_objects_or_image_alone_are_insufficient(self):
        for kwargs in ({}, {"openwrt": self.work, "objects": True}):
            with self.assertRaisesRegex(ValueError, "--openwrt"):
                checks.verify(None, None, None, fit=self.work / "fixture.itb", **kwargs)

    @unittest.skipUnless(all(shutil.which(n) for n in TOOLS), "requires FIT and SquashFS utilities")
    def test_default_fit_rootfs_and_gzip_kernel(self):
        def run(*args):
            subprocess.run(args, cwd=self.work, check=True, capture_output=True, timeout=45)

        kernel = self.work / "linux"
        raw = kernel / "arch/arm64/boot/Image"
        raw.parent.mkdir(parents=True)
        raw.write_bytes(b"kernel fixture")
        (self.work / "Image.gz").write_bytes(gzip.compress(raw.read_bytes()))
        (self.work / "board.dts").write_text(
            '/dts-v1/; / { model = "Gemtek W1700K (OpenWrt U-Boot layout)"; '
            'compatible = "gemtek,w1700k-ubi"; };'
        )
        run("dtc", "-I", "dts", "-O", "dtb", "-o", "board.dtb", "board.dts")
        run("mksquashfs", self.root, "rootfs.bin", "-noappend", "-processors", "1", "-no-progress")
        (self.work / "test.its").write_text(
            """/dts-v1/;
/ {
    description = "Unbootable component comparison fixture";
    images {
        linux { data = /incbin/("Image.gz"); type = "kernel"; arch = "arm64";
            os = "linux"; compression = "gzip"; hash { algo = "sha256"; }; };
        board { data = /incbin/("board.dtb"); type = "flat_dt"; arch = "arm64";
            compression = "none"; hash { algo = "sha256"; }; };
        empty { data = "ignored"; type = "filesystem"; compression = "none";
            hash { algo = "sha256"; }; };
        system { data = /incbin/("rootfs.bin"); type = "filesystem"; compression = "none";
            hash { algo = "sha256"; }; };
    };
    configurations {
        default = "chosen";
        chosen { kernel = "linux"; fdt = "board"; loadables = "system"; };
    };
};"""
        )
        fit = self.work / "test.itb"
        run("mkimage", "-f", "test.its", fit)
        board = kernel.parent / "image-an7581-w1700k-ubi.dtb"
        shutil.copyfile(self.work / "board.dtb", board)
        # The separate DTB test validates the full compiled board wiring.
        with patch.object(checks.image, "verify_r6_network") as wiring:
            result = checks.check_fit(fit, kernel, self.apk, self.spec, self.modules)
            wiring.assert_called_once()
            self.assertEqual(result["configuration"]["rootfs"], "system")
            self.assertEqual(result["matched_files"], self.compare())
            self.assertEqual(result["dtb_sha256"], checks.verify_port.digest(board))
            target = SimpleNamespace(
                image=raw,
                kernel=kernel,
                spec=self.spec,
                fit=fit,
                header={"image_sha256": checks.verify_port.digest(raw)},
            )
            alias = self.apk / "usr/sbin/hostapd"
            alias.symlink_to("wpad")
            names = ["usr/sbin/hostapd", "usr/sbin/wpad", self.rpc]
            virt_guest.check_guest_files(target, self.apk, names)
            verified = target.header["fit"]
            self.assertFalse(verified["booted_fit"])
            self.assertEqual(verified["sha256"], result["sha256"])
            self.assertEqual(set(verified["matched_files"]), {"usr/sbin/wpad", self.rpc})
            virt_guest.check_guest_files(target, self.apk, names)
            board.write_bytes(board.read_bytes() + b"changed after build")
            with self.assertRaisesRegex(ValueError, "device tree differs"):
                checks.check_fit(fit, kernel, self.apk, self.spec, self.modules)
            with self.assertRaisesRegex(ValueError, "between boots"):
                virt_guest.check_guest_files(target, self.apk, names)
            board.unlink()
            board.symlink_to(self.work / "board.dtb")
            with self.assertRaisesRegex(ValueError, "aliased"):
                checks.check_fit(fit, kernel, self.apk, self.spec, self.modules)
            board.unlink()
            shutil.copyfile(self.work / "board.dtb", board)
            (self.apk / self.rpc).chmod(0o644)
            with self.assertRaisesRegex(ValueError, "between boots"):
                virt_guest.check_guest_files(target, self.apk, names)
            (self.apk / self.rpc).chmod(0o755)
            with self.assertRaisesRegex(ValueError, "between boots"):
                virt_guest.check_guest_files(target, self.apk, names[1:])
            (self.apk / self.rpc).write_text("replaced file")
            with self.assertRaisesRegex(ValueError, "between boots"):
                virt_guest.check_guest_files(target, self.apk, names)
            target.header.pop("fit")
            with self.assertRaisesRegex(ValueError, "guest APK differ"):
                virt_guest.check_guest_files(target, self.apk, names)
            raw.write_bytes(b"unrelated kernel")
            with self.assertRaisesRegex(ValueError, "kernel differs"):
                checks.check_fit(fit, kernel, self.apk, self.spec, self.modules)


if __name__ == "__main__":
    unittest.main()
