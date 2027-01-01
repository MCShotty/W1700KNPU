"""Boot the unmodified r6 Linux Image in a disconnected QEMU virt machine.

Use only a trusted local OpenWrt build. The test creates a small uncompressed
initramfs from local packages, not a firmware image. Its C init sends packets
only between virtual ports inside the guest. No TAP, bridge, firewall or disk
is attached on the host. The virtual board has neither a PPE nor a radio.
With --wan-vlan the guest places its WAN on VLAN 201. Only the VM changes.
"""

import argparse
import json
import re
import tempfile
from pathlib import Path

import check_offload_build as checks
import virt_guest
from triband import bridge
from verify_port import digest

# In load order. Keep the virtual machine independent of procd, kernel
# autoload and /etc on the build host. These names refer to packaged .ko files.
FLOW_MODULES = [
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
    "nf_reject_ipv4",
    "nf_reject_ipv6",
    "nft_reject",
    "nft_reject_inet",
]
MODULES = FLOW_MODULES + [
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
]
FLOW_PACKAGES = (
    "kmod-nf-flow",
    "kmod-nft-offload",
    "kmod-nft-bridge",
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
PACKAGES = (
    tuple(p for p in checks.DRIVER_PACKAGES if "firmware" not in p and p not in FLOW_PACKAGES)
    + FLOW_PACKAGES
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


def transactions(firewall, ucode, *, wan_vlan=False):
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
    bridge.check(firewall, ucode, rendered=rendered, wan_vlan=wan_vlan)
    if wan_vlan:
        for label in ("control", "policy"):
            # Deny untagged packets on the physical parent. The valid
            # WAN for these test rules is the tagged child only.
            assert commands[label].count('oifname "eth1"') == 2
            assert commands[label].count("udp dport 59999") == 1
            commands[label] = (
                commands[label]
                .replace('oifname "eth1"', 'oifname "eth1.201"')
                .replace("udp dport 59999", 'iifname "eth1" counter drop;\n        udp dport 59999')
            )
        assert '"eth1.201"' in rendered["start"]
        hook = rendered["start"].split("flowtable ft {", 1)[1].split("}", 1)[0]
        assert '"eth1"' in hook and '"eth1.201"' not in hook
    commands["start"] = rendered["start"]
    commands["route_only_retry"] = rendered["route_only_retry"]
    for action, code in (("late", 0), ("replace", 2), ("leave", 0)):
        trailer = f"exit {code}\n"
        assert rendered[action].endswith(trailer)
        commands[action] = rendered[action].removesuffix(trailer)
    return commands


def write_rules(work, commands, *, wan_vlan=False):
    extras = {}
    if wan_vlan:
        path = work / "wan-vlan"
        path.write_text("201\n")
        extras[path.name] = path
    for label, text in commands.items():
        path = work / (label + ".nft")
        path.write_text(text)
        extras[path.name] = path
    return extras


def make_ramdisk(work, target, commands, *, wan_vlan=False):
    version = target.version
    root = work / "packages"
    root.mkdir()
    versions = checks.unpack(target.build, root, PACKAGES)
    paths = [f"lib/modules/{version}/{name}.ko" for name in MODULES]
    for name, item in target.checked["modules"].items():
        path = f"lib/modules/{version}/{name}.ko"
        assert path in paths and digest(root / path) == item["apk_module_sha256"]
    files = [
        "usr/sbin/nft",
        "lib/firmware/regulatory.db",
        "lib/libc.so",
        "lib/libgcc_s.so.1",
        "usr/lib/libjansson.so.4",
        "usr/lib/libnftables.so.1",
        "usr/lib/libmnl.so.0",
        "usr/lib/libnftnl.so.11",
    ]
    extras = write_rules(work, commands, wan_vlan=wan_vlan)
    probe = virt_guest.peer_probe(target, work)
    extras[probe.name] = probe
    virt_guest.ramdisk(target, work, Path(__file__).with_suffix(".c"), paths, files, extras)
    return versions, digest(probe)


def check_matrix(result, *, wan_vlan=False):
    if wan_vlan:
        assert result["wan_vlan"] == 201 and result["rejected_tags"] == 6
        assert result["after_tag_checks"] == 10
    else:
        assert not {"wan_vlan", "rejected_tags", "after_tag_checks"} & result.keys()
    assert result["refused"] == 2
    assert result["disabled"] == 0 and result["enabled"] == 10 and result["fw4"] == 8
    for route, count in (("routed", 192), ("bridged", 128)):
        assert result[f"control_{route}"] == count
        assert 0 < result[f"flowtable_{route}"] < count


def check_forwarding(result, *, wan_vlan=False):
    check_matrix(result, wan_vlan=wan_vlan)
    assert result["modules"] == len(MODULES)
    assert result["packets"] == (1298 if wan_vlan else 1292) and result["retained"] == 8
    assert result["added"] == result["replaced"] == result["after_removal"] == 2
    assert result["old_port_active"] == result["replacement_active"] == 0
    assert result["peer_before"] == result["neighbor_before"] == 2
    assert result["peer_remaining"] == 0 and result["peer_rebound"] == 2
    assert result["neighbor_after"] == 2 and result["original_after"] == 8
    return result


def verify(openwrt, qemu, ucode, ram_dir, wan_vlan=False):
    target = virt_guest.Target(openwrt)
    commands = transactions(
        target.firewall, ucode or target.staging / "hostpkg/bin/ucode", wan_vlan=wan_vlan
    )
    with tempfile.TemporaryDirectory(dir=target.build / "tmp") as tmp:
        work = Path(tmp).resolve()
        packages, probe = make_ramdisk(work, target, commands, wan_vlan=wan_vlan)
        results = check_forwarding(virt_guest.boot(target, qemu, work, ram_dir), wan_vlan=wan_vlan)
        return target.header | {
            "scope": "Linux software forwarding on isolated TAPs. No physical PPE or Wi-Fi.",
            "packages": packages,
            "peer_probe": probe,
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
    cli.add_argument(
        "--wan-vlan", action="store_true", help="Use an isolated 802.1Q WAN on VLAN 201"
    )
    print(json.dumps(verify(**vars(cli.parse_args())), indent=2))
