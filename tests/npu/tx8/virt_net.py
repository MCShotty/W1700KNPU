"""Boot the unmodified r6 Linux Image in a disconnected QEMU virt machine.

Use only a trusted local OpenWrt build. The test creates a small uncompressed
initramfs from local packages, not a firmware image. Its C init sends packets
only between virtual ports inside the guest. No TAP, bridge, firewall or disk
is attached on the host. The virtual board has neither a PPE nor a radio.
"""

import argparse
import json
import mmap
import os
import re
import subprocess
import tempfile
from pathlib import Path

import check_offload_build as checks
from triband import bridge
from verify_port import digest

# In load order. Keep the virtual machine independent of procd, kernel
# autoload and /etc on the build host. These names refer to packaged .ko files.
MODULES = [
    "tun",
    "nf_defrag_ipv4",
    "nf_defrag_ipv6",
    "nf_conntrack",
    "nf_conntrack_bridge",
    "nfnetlink",
    "nf_tables",
    "nft_meta_bridge",
    "nf_flow_table",
    "nf_flow_table_inet",
    "nft_flow_offload",
    "nft_ct",
    "nf_nat",
    "nft_masq",
    "nft_chain_nat",
    "nft_nat",
    "mt7530",
    "mt7530-mmio",
    "compat",
    "cfg80211",
    "mac80211",
    "airoha_npu",
    "airoha-eth",
    "mt76",
    "mt76-connac-lib",
    "hwmon",
    "mt7996e",
    "nf_reject_ipv4",
    "nf_reject_ipv6",
    "nft_reject",
    "nft_reject_inet",
]
PACKAGES = tuple(p for p in checks.DRIVER_PACKAGES if "firmware" not in p) + (
    "kmod-tun",
    "kmod-nf-conntrack",
    "kmod-nfnetlink",
    "kmod-nft-core",
    "kmod-nft-nat",
    "kmod-nf-nat",
    "kmod-hwmon-core",
    "kmod-nf-reject",
    "kmod-nf-reject6",
    "wireless-regdb",
    "nftables-json",
    "libc",
    "libgcc1",
    "libnftnl11",
    "libmnl0",
    "jansson4",
)

# Count only the original forward chains in this A/B, before installing
# the actual fw4 output. Use different ports so the tuples cannot overlap.
POLICY = """table inet fw4 {
    counter routed {}
    chain srcnat {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "eth1" ip saddr 192.0.2.2 udp dport { 9010, 9110 } snat ip to 198.51.100.1
        oifname "eth1" ip saddr 192.0.2.2 tcp dport { 9011, 9111 } snat ip to 198.51.100.1
    }
    flowtable ft {
        hook ingress priority 0;
        devices = { "eth0", "eth1", "wlan0", "wlan0.sta*" };
        counter;
        flags offload;
    }
    chain forward {
        type filter hook forward priority filter; policy accept;
        udp dport 59999 counter drop;
        meta l4proto { tcp, udp } counter name "routed";
        meta l4proto { tcp, udp } flow offload @ft;
        ct state established,related counter accept;
    }
}
table bridge fw4 {
    counter bridged {}
    flowtable fb {
        hook ingress priority 0;
        devices = { "eth0", "wlan0", "wlan0.sta*" };
        counter;
        flags offload;
    }
    chain forward {
        type filter hook forward priority filter; policy accept;
        meta l4proto { tcp, udp } counter name "bridged";
        meta ibrname "br-lan" meta obrname "br-lan" meta l4proto { tcp, udp } flow offload @fb;
        ct state established,related counter accept;
    }
}
"""
MARKER = b"W1700K-VIRT-CHECK\n"


def transactions(firewall, ucode):
    control, tables = re.subn(r"    flowtable f[bt] \{.*?\n    }\n", "", POLICY, flags=re.DOTALL)
    control, rules = re.subn(r"^.*flow offload @.*\n", "", control, flags=re.MULTILINE)
    assert tables == rules == 2
    commands = {
        "control": control,
        "policy": "delete table inet fw4\ndelete table bridge fw4\n" + POLICY,
        "route-counter": "list counter inet fw4 routed\n",
        "bridge-counter": "list counter bridge fw4 bridged\n",
        "list-routed": "list flowtable inet fw4 ft\n",
        "list-bridged": "list flowtable bridge fw4 fb\n",
    }

    # Use the real ucode with the upstream mock interfaces. The mock
    # records exit status on the last line, outside the nft script.
    rendered = {}
    bridge.check(firewall, ucode, rendered=rendered)
    commands["start"] = rendered["start"]
    for action, code in (("late", 0), ("replace", 2), ("leave", 0)):
        trailer = f"exit {code}\n"
        assert rendered[action].endswith(trailer)
        commands[action] = rendered[action].removesuffix(trailer)
    return commands


def make_ramdisk(work, build, kernel, toolchain, version, commands, checked):
    root = work / "packages"
    root.mkdir()
    versions = checks.unpack(build, root, PACKAGES)
    paths = [f"lib/modules/{version}/{name}.ko" for name in MODULES]
    for name, item in checked["modules"].items():
        path = f"lib/modules/{version}/{name}.ko"
        assert path in paths and digest(root / path) == item["apk_module_sha256"]
    files = paths + [
        "usr/sbin/nft",
        "lib/firmware/regulatory.db",
        "lib/libc.so",
        "lib/libgcc_s.so.1",
        "usr/lib/libjansson.so.4",
        "usr/lib/libnftables.so.1",
        "usr/lib/libmnl.so.0",
        "usr/lib/libnftnl.so.11",
    ]
    (work / "modules").write_text("".join("/" + name + "\n" for name in paths))
    compiler = toolchain / "bin/aarch64-openwrt-linux-musl-gcc"
    subprocess.run(
        [
            compiler,
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-static",
            "-mcpu=cortex-a53",
            Path(__file__).with_suffix(".c"),
            "-o",
            work / "init",
        ],
        check=True,
    )

    # gen_init_cpio describes device nodes without mknod or host root.
    entries = [
        "dir /proc 0555 0 0",
        "dir /sys 0555 0 0",
        "dir /dev 0755 0 0",
        "dir /dev/net 0755 0 0",
        "dir /tmp 1777 0 0",
        "nod /dev/net/tun 0600 0 0 c 10 200",
        "nod /dev/null 0666 0 0 c 1 3",
        "nod /dev/random 0666 0 0 c 1 8",
        "nod /dev/urandom 0666 0 0 c 1 9",
        "nod /dev/console 0600 0 0 c 5 1",
        f"file /init {work}/init 0755 0 0",
        f"file /modules {work}/modules 0444 0 0",
    ]
    directories = set()
    for name in files:
        path = (root / name).resolve(strict=True)
        assert path.is_relative_to(root) and path.is_file()
        for parent in reversed(Path(name).parents):
            if parent != Path(".") and parent not in directories:
                entries.append(f"dir /{parent} 0755 0 0")
                directories.add(parent)
        entries.append(f"file /{name} {path} 0755 0 0")
    entries.append("slink /lib/ld-musl-aarch64.so.1 libc.so 0777 0 0")
    for label, text in commands.items():
        path = work / (label + ".nft")
        path.write_text(text)
        entries.append(f"file /{path.name} {path} 0444 0 0")
    listing = work / "ramdisk.list"
    listing.write_text("\n".join(entries) + "\n")
    subprocess.run(
        [kernel / "usr/gen_init_cpio", "-t", "0", "-o", work / "init.cpio", listing], check=True
    )
    return versions


def read_report(memory, version):
    start = memory.find(MARKER)
    if start < 0:
        raise ValueError("No test report from the guest kernel")
    page = memory[start : start + 4096].split(b"\0", 1)[0].decode("ascii", "replace")
    lines = page.splitlines()[1:]
    if not lines or lines[-1] != "PASS":
        raise ValueError(f"Guest test did not complete\n{page}")
    pairs = [line.split("=", 1) for line in lines[:-1]]
    report = dict(pairs)
    assert len(pairs) == len(report)
    assert report.pop("kernel") == version and report.pop("machine") == "aarch64"
    result = {k: int(v) for k, v in report.items()}
    assert result["modules"] == len(MODULES)
    assert result["packets"] == 1100 and result["refused"] == 2
    assert result["disabled"] == 0 and result["enabled"] == 10
    assert result["fw4"] == result["retained"] == 8
    assert result["added"] == result["replaced"] == result["after_removal"] == 2
    assert result["old_port_active"] == result["replacement_active"] == 0
    for route, count in (("routed", 192), ("bridged", 128)):
        assert result[f"control_{route}"] == count
        assert 0 < result[f"flowtable_{route}"] < count
    return result


def boot(qemu, image, initrd, version, ram_dir):
    # The selected AN7581 kernel lacks a PL011 console. No need to
    # reconfigure it. PID 1 leaves a small result in guest RAM instead.
    with tempfile.TemporaryDirectory(dir=ram_dir) as folder:
        ram = Path(folder).resolve() / "memory"
        if "," in str(ram):
            raise ValueError("Use a QEMU memory directory without commas")
        with ram.open("w+b") as stream:
            stream.truncate(256 << 20)
            subprocess.run(
                [
                    qemu,
                    "-no-user-config",
                    "-nodefaults",
                    "-machine",
                    "virt,gic-version=3,memory-backend=ram",
                    "-object",
                    f"memory-backend-file,id=ram,size=256M,share=on,mem-path={ram}",
                    "-m",
                    "256M",
                    "-smp",
                    "2",
                    "-cpu",
                    "cortex-a53",
                    "-accel",
                    "tcg",
                    "-nic",
                    "none",
                    "-display",
                    "none",
                    "-serial",
                    "none",
                    "-monitor",
                    "none",
                    "-no-reboot",
                    "-kernel",
                    image,
                    "-initrd",
                    initrd,
                    "-append",
                    "rdinit=/init panic=1",
                ],
                check=True,
                timeout=180,
            )
            with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
                return read_report(data, version)


def verify(openwrt, qemu, ucode, ram_dir):
    build = openwrt.resolve(strict=True)
    spec = checks.tx8_candidate.read_spec(checks.ROOT, "r6")
    version = spec["kernel"]
    target = build / "build_dir/target-aarch64_cortex-a53_musl"
    platform = target / "linux-airoha_an7581"
    kernel = platform / ("linux-" + version)
    image = kernel / "arch/arm64/boot/Image"
    staging = build / "staging_dir"
    os.environ["STAGING_DIR"] = str(staging / "target-aarch64_cortex-a53_musl")
    (toolchain,) = staging.glob("toolchain-aarch64_cortex-a53_gcc-*_musl")
    (mt76,) = platform.glob("mt76-20*")
    (wireless,) = (platform / "mac80211-regular").glob("backports-*")
    (firewall,) = target.glob("firewall4-20*")
    checked = checks.verify(kernel, mt76, wireless, openwrt=build)
    commands = transactions(firewall, ucode or staging / "hostpkg/bin/ucode")
    with tempfile.TemporaryDirectory(dir=build / "tmp") as tmp:
        work = Path(tmp).resolve()
        packages = make_ramdisk(work, build, kernel, toolchain, version, commands, checked)
        results = boot(qemu, image, work / "init.cpio", version, ram_dir or work)
        return {
            "openwrt": spec["version"],
            "kernel": version,
            "image_sha256": digest(image),
            "machine": "virt",
            "cpu": "cortex-a53",
            "physical": False,
            "scope": "Linux software forwarding on isolated TAPs. No physical PPE or Wi-Fi.",
            "packages": packages,
            "modules": MODULES,
            "guest": results,
        }


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--openwrt", type=Path, required=True)
    cli.add_argument("--qemu", default="qemu-system-aarch64")
    cli.add_argument("--ucode", help="Host ucode executable, defaults to the staged version")
    cli.add_argument("--ram-dir", type=Path, help="Private temporary guest RAM, needs 256 MiB")
    print(json.dumps(verify(**vars(cli.parse_args())), indent=2))
