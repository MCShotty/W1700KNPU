"""Check unstripped ARM64 networking modules or their linked Kbuild objects.

Verifies the selected r6 source hashes, symbol ownership and initial parameter
values. Actual load-time options, MCU readiness and hardware admission require
a running W1700K. The --objects mode cannot check module vermagic.
Use --openwrt only with a trusted local build. It examines unsigned local
packages offline without installing or running them. Add --fit to compare
the kernel, OpenWrt board DTB and network files with a completed local FIT.
"""

import argparse
import gzip
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

import verify_port
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import tx8_candidate
import verify_merged_image as image

PARAMETERS = {
    "airoha-eth": {
        "tx8_cdm4_accounting": 1,
        "tx8_cdm4_limit": 512,
        "tx8_cdm4_spill": 1,
        "tx8_ppe_counters": 0,
        "tx8_wifi_counters": 0,
        "tx8_g2_direct": 0,
        "tx8_g2_probes": 0,
        "tx8_cdm4_probes": 0,
    },
    "mt7996e": {
        "tx8_ppe_mlo": 1,
        "tx8_shared_ppe": 1,
        "tx8_latency_tids": 0xF9,
        "tx8_tid_secondary": 0xAA,
        "tx8_third_tids": 0,
        "tx8_wmm_guard": 0,
        "tx8_mcu_counters": 0,
    },
}


def parameter(elf, symbols, key):
    data = symbols.get_symbol_by_name(key) or []
    if len(data) != 1 or not symbols.get_symbol_by_name("__param_" + key):
        raise ValueError(f"Missing or ambiguous module parameter {key}")
    symbol = data[0]
    section = symbol["st_shndx"]
    size = symbol["st_size"]
    offset = symbol["st_value"]
    if not isinstance(section, int) or size not in (1, 4):
        raise ValueError(f"Invalid parameter storage for {key}")
    owner = elf.get_section(section)
    if offset + size > owner["sh_size"] or not (owner["sh_flags"] & 2):
        raise ValueError(f"Out of bounds parameter {key}")
    if owner["sh_type"] == "SHT_NOBITS":
        return 0
    if owner["sh_type"] != "SHT_PROGBITS":
        raise ValueError(f"Unsupported section for {key}")
    return int.from_bytes(owner.data()[offset : offset + size], "little")


def inspect(path, release, version):
    name = path.stem
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        assert elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_AARCH64" and elf.little_endian
        info = elf.get_section_by_name(".modinfo")
        entries = [s.decode() for s in info.data().split(b"\0") if s] if info else []
        if path.suffix == ".ko":
            tags = [s for s in entries if s.startswith("vermagic=")]
            assert tags == [f"vermagic={release} SMP mod_unload aarch64"], (name, tags)
        image.verify_radio_revision(name + ".ko", entries, version)
        table = elf.get_section_by_name(".symtab")
        defined, imports = set(), set()
        for symbol in table.iter_symbols():
            if symbol.name:
                dest = imports if symbol["st_shndx"] == "SHN_UNDEF" else defined
                dest.add(symbol.name)
        image.verify_control_ownership(name + ".ko", defined, imports)
        defaults = {key: parameter(elf, table, key) for key in PARAMETERS.get(name, {})}
        if defaults != PARAMETERS.get(name, {}):
            raise ValueError(f"Unexpected {name} default parameters: {defaults}")
        row = {"sha256": verify_port.digest(path)}
        if defaults:
            row["defaults"] = defaults
        if path.suffix == ".ko":
            (module,) = [s[5:] for s in entries if s.startswith("name=")]
            if module != name.replace("-", "_"):
                raise ValueError(f"Wrong module name for {name}")
            (dependencies,) = [s[8:] for s in entries if s.startswith("depends=")]
            row["depends"] = sorted(filter(None, dependencies.replace("-", "_").split(",")))
        return row, defined, imports


DRIVER_PACKAGES = (
    "kmod-airoha-npu",
    "kmod-airoha-eth",
    "kmod-dsa-mt7530",
    "kmod-dsa-mt7530-mmio",
    "kmod-nf-flow",
    "kmod-nft-offload",
    "kmod-nft-bridge",
    "kmod-mt76-core",
    "kmod-mt76-connac",
    "kmod-mt7996e",
    "kmod-mac80211",
    "kmod-cfg80211",
    "kmod-mt7996-firmware",
    "kmod-mt7996-firmware-common",
    "airoha-en7581-mt7996-npu-firmware",
)
USER_PACKAGES = (
    "wifi-scripts",
    "firewall4",
    "wpad-openssl",
    "hostapd-common",
    "ucode",
    "ucode-mod-nl80211",
    "luci-app-airoha-flowsense",
)


def unpack(build, root, names):
    """Inspect a single, unambiguous set of locally built OpenWrt APKs."""
    apk = [build / "staging_dir/host/bin/apk", "--no-network", "--allow-untrusted"]
    versions = {}
    files = []
    for name in names:
        matches = list((build / "bin").rglob(f"{name}-[0-9]*.apk"))
        if len(matches) != 1:
            raise ValueError(f"Expected one APK for {name}, found {len(matches)}")
        (path,) = matches
        info = subprocess.check_output([*apk, "adbdump", path], text=True)
        (package,) = re.findall(r"^  name: (\S+)$", info, re.MULTILINE)
        (version,) = re.findall(r"^  version: (\S+)$", info, re.MULTILINE)
        if package != name or path.name != f"{package}-{version}.apk":
            raise ValueError(f"Unexpected package identity for {name}")
        versions[name] = version
        files.append(path)
    subprocess.run(
        [*apk, "extract", "--no-chown", "--destination", root, *files],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    return versions


def module_payload(objcopy, linked, staged, packaged, scratch, expected):
    """Strip the inspected Kbuild file, even while OpenWrt rebuilds its staging tree."""
    if linked.is_symlink() or not linked.is_file() or verify_port.digest(linked) != expected:
        raise ValueError(f"Missing or changed Kbuild module for {linked.stem}")
    # OpenWrt clears root-<target> before installing the full package set.
    # Its intermediate copy is useful evidence when present, never the source
    # of the reference bytes for this comparison.
    if staged.is_symlink() or (staged.exists() and verify_port.digest(staged) != expected):
        raise ValueError(f"Wrong staged Kbuild module for {linked.stem}")
    subprocess.run([objcopy, *image.KMOD_OBJCOPY_ARGS, linked, scratch], check=True)
    if verify_port.digest(linked) != expected:
        raise ValueError(f"Kbuild module changed during stripping: {linked.stem}")
    digest = verify_port.digest(scratch)
    if packaged.is_symlink() or not packaged.is_file() or verify_port.digest(packaged) != digest:
        raise ValueError(f"Wrong stripped module in package for {linked.stem}")
    return digest


def check_payload(build, root, mt76, spec, modules, kbuild):
    """Compare packaged code with Kbuild after OpenWrt's exact strip step."""
    staging = build / "staging_dir"
    config = (build / ".config").read_text()
    if verify_port.digest(build / ".config") != spec["config_sha256"]:
        raise ValueError("Mismatched OpenWrt configuration")
    (gcc,) = re.findall(r'^CONFIG_GCC_VERSION="([0-9.]+)"$', config, re.MULTILINE)
    toolchain = staging / f"toolchain-aarch64_cortex-a53_gcc-{gcc}_musl"
    objcopy = toolchain / "bin/aarch64-openwrt-linux-musl-objcopy"
    folder = Path("lib/modules") / spec["kernel"]
    built = staging / "target-aarch64_cortex-a53_musl/root-airoha" / folder
    scratch = root / "expected.ko"
    for name, row in modules.items():
        path = kbuild[name]
        row["apk_module_sha256"] = module_payload(
            objcopy, path, built / path.name, root / folder / path.name, scratch, row["sha256"]
        )

    fw = root / "lib/firmware/airoha"
    code = (fw / "en7581_MT7996_npu_rv32.bin").read_bytes()
    data = (fw / "en7581_MT7996_npu_data.bin").read_bytes()
    manifest = fw / "w1700k-npu-pair.json"
    image.require_pair_pins(spec["checked_npu_pair"], code, data)
    image.npu_image.validate(code, data, json.loads(manifest.read_bytes()))
    if verify_port.digest(manifest) != verify_port.digest(
        build / "bin/npu-checked" / manifest.name
    ):
        raise ValueError("Checked pair manifest changed during packaging")
    wifi = root / "lib/firmware/mediatek/mt7996"
    expected = ("mt7996_wm.bin", "mt7996_wa.bin", "mt7996_dsp.bin", "mt7996_rom_patch.bin")
    for name in expected:
        if verify_port.digest(wifi / name) != verify_port.digest(mt76 / "firmware/mt7996" / name):
            raise ValueError(f"Unexpected Wi-Fi firmware in package for {name}")


# These names are fixed by the r6 APKs. Do not derive paths from the image.
NETWORK_PAYLOAD = (
    *image.R6_WIFI_SCRIPTS,
    "etc/config/firewall",
    "sbin/fw4",
    "usr/share/firewall4/main.uc",
    "usr/share/firewall4/templates/ruleset.uc",
    "usr/share/ucode/fw4.uc",
    "usr/libexec/rpcd/luci.airoha_flowsense",
    "usr/sbin/wpad",
    "usr/bin/ucode",
    "usr/lib/ucode/nl80211.so",
    "lib/firmware/airoha/en7581_MT7996_npu_rv32.bin",
    "lib/firmware/airoha/en7581_MT7996_npu_data.bin",
    "lib/firmware/airoha/w1700k-npu-pair.json",
    "lib/firmware/mediatek/mt7996/mt7996_wm.bin",
    "lib/firmware/mediatek/mt7996/mt7996_wa.bin",
    "lib/firmware/mediatek/mt7996/mt7996_dsp.bin",
    "lib/firmware/mediatek/mt7996/mt7996_rom_patch.bin",
)


def regular(root, name):
    path = root / name
    if not path.is_file() or path.resolve() != root.resolve() / name:
        raise ValueError(f"Missing or aliased network file: {name}")
    return path


def fit_files(release, modules):
    return [f"lib/modules/{release}/{name}.ko" for name in modules] + list(NETWORK_PAYLOAD)


def match_network_files(packages, installed, spec, modules):
    """Check what survived rootfs assembly, including stale same-version replacements."""
    if regular(installed, "etc/openwrt_version").read_text().strip() != spec["version"]:
        raise ValueError("FIT revision differs from the selected build")
    expected = {
        f"lib/modules/{spec['kernel']}/{name}.ko": info["apk_module_sha256"]
        for name, info in modules.items()
    }
    verified = {}
    for name in fit_files(spec["kernel"], modules):
        apk = regular(packages, name)
        actual = regular(installed, name)
        digest = verify_port.digest(apk)
        if digest != expected.get(name, digest) or verify_port.digest(actual) != digest:
            raise ValueError(f"FIT and checked APK bytes differ: {name}")
        if (apk.stat().st_mode ^ actual.stat().st_mode) & 0o111:
            raise ValueError(f"FIT and APK execute bits differ: {name}")
        verified[name] = digest
    return verified


def built_dtb_sha256(kernel):
    # OpenWrt enables DT symbols. An ad-hoc compile without -@ has
    # different bytes even when the normalized network topology agrees.
    board = regular(kernel.resolve(strict=True).parent, "image-an7581-w1700k-ubi.dtb")
    return verify_port.digest(board)


@contextmanager
def network_rootfs(fit, kernel, spec, names):
    """Extract only the requested paths from the FIT's selected filesystem."""
    names = sorted(set(names))
    for name in names:
        if not name or name.startswith(("/", "-")) or ".." in Path(name).parts:
            raise ValueError("Expected a relative network payload path")
    start = verify_port.digest(fit)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        selected, _, parts = image.extract_fit_components(fit, work)
        model, _ = image.board_identity(parts["fdt"])
        image.verify_r6_network(parts["fdt"])
        board = built_dtb_sha256(kernel)
        if verify_port.digest(parts["fdt"]) != board:
            raise ValueError("FIT device tree differs from the selected OpenWrt DTB")
        built = verify_port.digest(kernel / "arch/arm64/boot/Image")
        with gzip.open(parts["kernel"], "rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != built:
                raise ValueError("FIT kernel differs from the selected Kbuild Image")
        installed = work / "rootfs"
        image.run(
            [
                "unsquashfs",
                "-processors",
                "1",
                "-no-xattrs",
                "-no-progress",
                "-no-wildcards",
                *image._unsquashfs_extra_flags(),
                "-d",
                installed,
                parts["rootfs"],
                "etc/openwrt_version",
                *names,
            ]
        )
        if regular(installed, "etc/openwrt_version").read_text().strip() != spec["version"]:
            raise ValueError("FIT revision differs from the selected build")
        yield (
            installed,
            {
                "sha256": start,
                "configuration": selected,
                "model": model,
                "kernel_image_sha256": built,
                "dtb_sha256": board,
                "scope": "Network payload equivalence only. No signature trust, boot or device checks.",
            },
        )
    if verify_port.digest(fit) != start:
        raise ValueError("FIT changed during network comparison")


def check_fit(fit, kernel, packages, spec, modules):
    """Bind the APK comparison to the default configuration of a local sysupgrade image."""
    names = fit_files(spec["kernel"], modules)
    with network_rootfs(fit, kernel, spec, names) as (installed, info):
        info["matched_files"] = match_network_files(packages, installed, spec, modules)
    return info


def verify(kernel, mt76, wireless, objects=False, openwrt=None, fit=None):
    if fit is not None and (openwrt is None or objects):
        raise ValueError("A FIT comparison requires --openwrt and linked kernel modules")
    spec = tx8_candidate.read_spec(ROOT, "r6")
    verify_port.verify_files(mt76, spec["radio_files"])
    verify_port.verify_files(wireless, spec["wireless_files"])
    verify_port.verify_files(kernel, spec["network_files"])
    header = kernel / "include/linux/soc/airoha/airoha_offload.h"
    if verify_port.digest(header) != spec["header_sha256"]:
        raise ValueError("Unexpected offload header")
    drivers = kernel / "drivers/net/ethernet/airoha"
    verify_port.verify_files(drivers, spec["ppe_sources"])
    if verify_port.digest(drivers / "airoha_npu.c") != spec["driver_sha256"]:
        raise ValueError("Unexpected NPU provider")
    files = [
        drivers / "airoha_npu",
        drivers / "airoha-eth",
        kernel / "drivers/net/dsa/mt7530",
        kernel / "drivers/net/dsa/mt7530-mmio",
        kernel / "net/netfilter/nf_flow_table_inet",
        kernel / "net/netfilter/nft_flow_offload",
        kernel / "net/bridge/netfilter/nf_conntrack_bridge",
        kernel / "net/netfilter" / ("nf_flow_table_core" if objects else "nf_flow_table"),
        mt76 / "mt76",
        mt76 / "mt76-connac-lib",
        mt76 / "mt7996/mt7996e",
        wireless / "net/mac80211/mac80211",
        wireless / "net/wireless/cfg80211",
    ]
    if not objects:
        files.append(kernel / "net/bridge/netfilter/nft_meta_bridge")
    modules = {}
    kbuild = {}
    for base in files:
        path = base.with_suffix(".o" if objects else ".ko")
        modules[base.name] = inspect(path, spec["kernel"], spec["version"])
        kbuild[base.name] = path
    edges = [
        ("mt7996e", "mt76", "mt76_npu_init"),
        ("mt76", "airoha_npu", "airoha_npu_wlan_alloc_queue_mem"),
        ("mt76", "airoha-eth", "airoha_ppe_get_dev"),
        ("airoha-eth", "airoha_npu", "airoha_npu_get"),
        ("mt7996e", "cfg80211", "cfg80211_dscp_to_up"),
        ("mac80211", "cfg80211", "cfg80211_dscp_to_up"),
        (
            "mt7996e",
            "nf_flow_table_core" if objects else "nf_flow_table",
            "nf_flow_table_cleanup_peer",
        ),
    ]
    for consumer, provider, symbol in edges:
        definitions = modules[provider][1]
        export = ("__export_symbol_" if objects else "__ksymtab_") + symbol
        if symbol not in modules[consumer][2] or not {symbol, export} <= definitions:
            raise ValueError(f"Missing {consumer} reference or {provider} export for {symbol}")
        if not objects and provider.replace("-", "_") not in modules[consumer][0]["depends"]:
            raise ValueError(f"Missing module dependency on {provider} in {consumer}")
    result = {
        "version": spec["version"],
        "objects_only": objects,
        "physical": False,
        "modules": {k: v[0] for k, v in modules.items()},
        "checked_references": edges,
    }
    if openwrt:
        if objects:
            raise ValueError("An APK comparison needs the linked .ko files")
        inputs = tx8_candidate.mainline_inputs(ROOT, spec)
        mainline = json.loads(inputs[tx8_candidate.MAINLINE])
        sources = {row["path"]: row["sha256"] for row in mainline["openwrt_files"]}
        sources.update(spec["recipes"] | spec["flowsense_files"])
        sources["package/kernel/mt76/Makefile"] = spec["mt76_recipe_sha256"]
        verify_port.verify_files(openwrt, sources)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            versions = unpack(openwrt, root, DRIVER_PACKAGES + USER_PACKAGES)
            image.verify_r6_package_releases(openwrt, versions, spec["kernel"])
            image.verify_r6_defaults(root)
            image.verify_r6_wifi_scripts(root, openwrt)
            check_payload(openwrt, root, mt76, spec, result["modules"], kbuild)
            result["package_versions"] = versions
            if fit is not None:
                result["fit"] = check_fit(fit, kernel, root, spec, result["modules"])
    return result


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    cli = argparse.ArgumentParser(description=__doc__)
    for opt in ("kernel", "mt76", "wireless"):
        cli.add_argument("--" + opt, type=Path, required=True)
    cli.add_argument("--objects", action="store_true")
    cli.add_argument("--openwrt", type=Path, help="Also verify trusted local network APKs")
    cli.add_argument(
        "--fit", type=Path, help="Also compare the default sysupgrade FIT to those APKs"
    )
    print(json.dumps(verify(**vars(cli.parse_args())), indent=2))
