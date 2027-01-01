#!/usr/bin/env python3
"""Audit an isolated r6 export using its locally cached OpenWrt source archives.

Rebuild the patched source trees in temporary storage. This does not use the
network, run make, write to the prepared checkout or verify an image.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import tx8_candidate
from prepare_build import r6_overlay_directories
from verify_merged_image import (
    image_versions,
    verify_r6_base_files,
    verify_r6_package_releases,
)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_files(tree, files):
    for path, pin in files.items():
        if digest(tree / path) != pin:
            raise ValueError(f"Patched source mismatch in {path}")
    return len(files)


def make_var(text, var):
    matches = re.findall(r"^" + re.escape(var) + r"\s*:?=\s*([^\s]+)\s*$", text, re.MULTILINE)
    if len(matches) != 1:
        raise ValueError(f"Missing or ambiguous {var}")
    return matches[0]


def extract(downloads, name, pin, path):
    archive = downloads / name
    if not re.fullmatch(r"[a-zA-Z0-9_.~-]+", name) or digest(archive) != pin:
        raise ValueError(f"Unexpected source archive {name}")
    subprocess.run(
        ["tar", "--no-same-owner", "--strip-components=1", "-xf", archive, "-C", path],
        check=True,
    )


def patch(source, paths):
    total = 0
    for directory in paths:
        for item in sorted(directory.iterdir()):
            if not item.is_file() or not item.name.endswith(".patch"):
                raise ValueError(f"Unexpected patch input {item}")
            cmd = ["patch", "-p1", "-f", "-s", "--no-backup-if-mismatch"]
            if "w1700k" in item.name:
                cmd.append("--fuzz=0")
            with item.open("rb") as stream:
                subprocess.run(cmd, cwd=source, stdin=stream, stdout=sys.stderr, check=True)
            total += 1
    return total


def packages(build, downloads, spec):
    for directory, pins in (
        ("kernel/mt76", spec["radio_files"]),
        ("kernel/mac80211", spec["wireless_files"]),
        ("network/services/hostapd", spec["hostapd_files"]),
        ("network/config/firewall4", spec["firewall_files"]),
        ("utils/ucode", {"lib/nl80211.c": spec["decoder_file_sha256"]}),
    ):
        pkg = build / "package" / directory
        recipe = (pkg / "Makefile").read_text()
        version = make_var(recipe, "PKG_SOURCE_VERSION")
        if pkg.name == "mac80211":
            name = f"backports-{version}.tar.zst"
            pin = make_var(recipe, "PKG_HASH")
            dirs = [
                pkg / "patches" / folder
                for folder in re.findall(
                    r"PatchDir,\$\(PKG_BUILD_DIR\),\$\(PATCH_DIR\)/([^,]+),", recipe
                )
            ]
            if not dirs or set(dirs) != set((pkg / "patches").iterdir()):
                raise ValueError("Incomplete backports series")
        else:
            date = make_var(recipe, "PKG_SOURCE_DATE").replace("-", ".")
            name = f"{pkg.name}-{date}~{version[:8]}.tar.zst"
            pin = make_var(recipe, "PKG_MIRROR_HASH")
            dirs = [pkg / "patches"]
        with tempfile.TemporaryDirectory() as work:
            tree = Path(work)
            extract(downloads, name, pin, tree)
            if (pkg / "src").exists():
                shutil.copytree(pkg / "src", tree, dirs_exist_ok=True)
            count = patch(tree, dirs)
            yield (
                pkg.name,
                {
                    "archive": name,
                    "sha256": pin,
                    "patches": count,
                    "files": verify_files(tree, pins),
                },
            )


def linux(build, downloads, spec):
    folder = build / "target/linux"
    release = spec["kernel"]
    minor = release.rsplit(".", 1)[0]
    generic = folder / "generic"
    targets = folder / "airoha"
    name = f"linux-{release}.tar.xz"
    pin = make_var((generic / f"kernel-{minor}").read_text(), f"LINUX_KERNEL_HASH-{release}")
    with tempfile.TemporaryDirectory() as work:
        tree = Path(work)
        extract(downloads, name, pin, tree)
        for files in (generic / "files", targets / f"files-{minor}"):
            shutil.copytree(files, tree, dirs_exist_ok=True, symlinks=True)
        dirs = [generic / f"{label}-{minor}" for label in ("backport", "pending", "hack")]
        count = patch(tree, [*dirs, targets / f"patches-{minor}"])
        pins = {
            "drivers/net/ethernet/airoha/airoha_npu.c": spec["driver_sha256"],
            "include/linux/soc/airoha/airoha_offload.h": spec["header_sha256"],
            **{f"drivers/net/ethernet/airoha/{k}": v for k, v in spec["ppe_sources"].items()},
            **spec["network_files"],
        }
        return {"archive": name, "sha256": pin, "patches": count, "files": verify_files(tree, pins)}


def package_selection(config, metadata):
    """Count package definitions, keeping other CONFIG_PACKAGE_* options separate."""
    enabled = set(re.findall(r"^CONFIG_PACKAGE_(\S+)=y$", config, re.MULTILINE))
    releases = {}
    for block in re.split(r"^Package: ", metadata, flags=re.MULTILINE)[1:]:
        name = block.split("\n", 1)[0]
        if name not in enabled:
            continue
        versions = re.findall(r"^Version: (\S+)$", block, re.MULTILINE)
        if name in releases or len(versions) != 1:
            raise ValueError(f"Missing or ambiguous package version for {name}")
        releases[name] = versions[0]
    return releases, sorted(enabled - releases.keys())


def audit(root, downloads):
    lock = json.loads((root / "firmware/source-lock.json").read_bytes())
    if lock.get("tx8_revision") != "r6":
        raise ValueError("Use the isolated mainline TX8 r6 export")
    build = root / lock["build_directory"]
    spec = tx8_candidate.read_spec(root, "r6")
    downloads = downloads or build / "dl"
    if digest(build / ".config") != spec["config_sha256"]:
        raise ValueError("Prepared .config differs from the selected configuration")
    public_dirs = r6_overlay_directories(root / "firmware/overlay/openwrt", build, lock)
    for directory in public_dirs:
        if directory.stat().st_mode & 0o7777 != 0o755:
            raise ValueError(f"Wrong r6 overlay directory mode: {directory.relative_to(build)}")
    versions = image_versions(root, build, lock)
    report = {"versions": versions, "physical": False, "image_built": False}
    # Defconfig indexes the packages with a full Git ID and a kernel
    # placeholder. Check the corresponding full versions for every package.
    releases, options = package_selection(
        (build / ".config").read_text(), (build / "tmp/.packageinfo").read_text()
    )
    verify_r6_base_files(spec["version"], releases.get("base-files", ""), index=True)
    report["base_files_index"] = releases["base-files"]
    verify_r6_package_releases(build, releases, spec["kernel"], index=True)
    report["selected_packages"] = len(releases)
    report["other_package_options"] = options
    report["overlay_directories"] = len(public_dirs)
    for name, tree in {"openwrt": build, "luci": build / "feeds/luci"}.items():
        rows = lock[name]["changed_files"]
        for entry in rows:
            path = tree / entry["path"]
            if digest(path) != entry["sha256"] or path.stat().st_mode & 0o7777 != int(
                entry["mode"], 8
            ):
                raise ValueError(f"Wrong contents or mode in {entry['path']}")
        report[name] = len(rows)
    for name, tree in [("openwrt", build), *((n, build / "feeds" / n) for n in lock["feeds"])]:
        head = subprocess.check_output(["git", "-C", tree, "rev-parse", "HEAD"], text=True).strip()
        if head != (
            lock["openwrt"]["base"] if name == "openwrt" else lock["feeds"][name]["commit"]
        ):
            raise ValueError(f"Unexpected checkout for {name}")
    report["packages"] = dict(packages(build, downloads, spec))
    report["linux"] = linux(build, downloads, spec)
    return report


if __name__ == "__main__":
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root", type=Path, default=ROOT, help="Export created by tx8_candidate.py"
    )
    parser.add_argument("--downloads", type=Path, help="Local build download cache")
    args = parser.parse_args()
    print(json.dumps(audit(args.root.resolve(), args.downloads), indent=2))
