"""Boot the unmodified r6 Linux Image in a disconnected QEMU virt machine.

Use only a trusted local OpenWrt build. The test creates a small uncompressed
initramfs from local packages, not a firmware image. Its C init sends packets
only between virtual ports inside the guest. No TAP, bridge, firewall or disk
is attached on the host. The virtual board has neither a PPE nor a radio.
Add --wan-vlan for VLAN 201 and/or --wan-pppoe for the Linux PPPoE
data path. The guest creates a session locally without ISP negotiation.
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

PPP_RESULTS = {
    "wan_pppoe",
    "wan_mtu",
    "mtu_control_replies",
    "mtu_flowtable_replies",
    "mtu_enabled",
    "mtu_disabled",
}

# In load order. Keep the virtual machine independent of procd, kernel
# autoload and /etc on the build host. These names refer to packaged .ko files.
PPP_MODULES = ("slhc", "ppp_generic", "pppox", "pppoe")
PPP_PACKAGES = ("kmod-slhc", "kmod-ppp", "kmod-pppox", "kmod-pppoe")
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


def transactions(firewall, ucode, *, wan_vlan=False, wan_pppoe=False):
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
    bridge.check(firewall, ucode, rendered=rendered, wan_vlan=wan_vlan, wan_pppoe=wan_pppoe)
    if wan_vlan or wan_pppoe:
        logical = "pppoe-wan" if wan_pppoe else "eth1.201"
        for label in ("control", "policy"):
            # Source NAT belongs on the logical WAN. Keep the flowtable
            # on the physical port and deny unencapsulated IP there.
            assert commands[label].count('oifname "eth1"') == 2
            assert commands[label].count("udp dport 59999") == 1
            commands[label] = (
                commands[label]
                .replace('oifname "eth1"', f'oifname "{logical}"')
                .replace("udp dport 59999", 'iifname "eth1" counter drop;\n        udp dport 59999')
            )
        assert f'"{logical}"' in rendered["start"]
        hook = rendered["start"].split("flowtable ft {", 1)[1].split("}", 1)[0]
        assert '"eth1"' in hook and '"eth1.201"' not in hook
        assert ('"pppoe-wan"' in hook) == wan_pppoe
    commands["start"] = rendered["start"]
    commands["route_only_retry"] = rendered["route_only_retry"]
    for action, code in (("late", 0), ("replace", 2), ("leave", 0)):
        trailer = f"exit {code}\n"
        assert rendered[action].endswith(trailer)
        commands[action] = rendered[action].removesuffix(trailer)
    return commands


def write_rules(work, commands, *, wan_vlan=False, wan_pppoe=False):
    extras = {}
    if wan_vlan:
        path = work / "wan-vlan"
        path.write_text("201\n")
        extras[path.name] = path
    if wan_pppoe:
        path = work / "wan-pppoe"
        path.write_text("42\n")
        extras[path.name] = path
    for label, text in commands.items():
        path = work / (label + ".nft")
        path.write_text(text)
        extras[path.name] = path
    return extras


TOKEN_BUILD = """obj-m := virt_tokens.o
NOSTDINC_FLAGS := -I$(MT76) \\
    -I$(HEADERS)/mac80211-backport/uapi -I$(HEADERS)/mac80211-backport \\
    -I$(HEADERS)/mac80211/uapi -I$(HEADERS)/mac80211 \\
    -include backport/autoconf.h -include backport/backport.h
ccflags-y += -DCONFIG_MT76_LEDS -DCONFIG_MT76_NPU -DCONFIG_MT7996_NPU
ccflags-y += -DCONFIG_MAC80211_MESH -DCONFIG_MAC80211_DEBUGFS
"""


def token_probe(target, work):
    """Call mt76's exported TX token helpers on a private guest-only IDR."""
    module = work / "tokens"
    module.mkdir()
    source = Path(__file__).with_name("virt_tokens.c")
    (module / source.name).write_bytes(source.read_bytes())
    (module / "Makefile").write_text(TOKEN_BUILD)
    headers = target.staging / "target-aarch64_cortex-a53_musl/usr/include"
    symvers = target.kernel.parent / "symvers"
    symbols = [symvers / name for name in ("mt76.symvers", "mac80211.regular.symvers")]
    virt_guest.build_module(
        target,
        module,
        f"MT76={target.mt76.resolve()}",
        f"HEADERS={headers.resolve(strict=True)}",
        "KBUILD_EXTRA_SYMBOLS=" + " ".join(str(p.resolve(strict=True)) for p in symbols),
    )
    return module / "virt_tokens.ko"


def make_ramdisk(work, target, commands, *, wan_vlan=False, wan_pppoe=False):
    version = target.version
    root = work / "packages"
    root.mkdir()
    packages = PACKAGES + (PPP_PACKAGES if wan_pppoe else ())
    versions = checks.unpack(target.build, root, packages)
    modules = MODULES + (list(PPP_MODULES) if wan_pppoe else [])
    paths = [f"lib/modules/{version}/{name}.ko" for name in modules]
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
    extras = write_rules(work, commands, wan_vlan=wan_vlan, wan_pppoe=wan_pppoe)
    probe = virt_guest.peer_probe(target, work)
    extras[probe.name] = probe
    tokens = token_probe(target, work)
    extras[tokens.name] = tokens
    virt_guest.ramdisk(target, work, Path(__file__).with_suffix(".c"), paths, files, extras)
    return versions, digest(probe), digest(tokens), modules


def check_matrix(result, *, wan_vlan=False, wan_pppoe=False):
    if wan_vlan:
        assert result["wan_vlan"] == 201 and result["rejected_tags"] == 6
        assert result["after_tag_checks"] == 10
    else:
        assert not {"wan_vlan", "rejected_tags", "after_tag_checks"} & result.keys()
    if wan_pppoe:
        assert result["wan_pppoe"] == 42 and result["wan_mtu"] == 1492
        assert result["mtu_control_replies"] == result["mtu_flowtable_replies"] == 2
        assert result["mtu_disabled"] == 0 and result["mtu_enabled"] == 10
    else:
        assert not PPP_RESULTS & result.keys()
    assert result["refused"] == 2
    assert result["disabled"] == 0 and result["enabled"] == 10 and result["fw4"] == 8
    for route, count in (("routed", 192), ("bridged", 128)):
        assert result[f"control_{route}"] == count
        assert 0 < result[f"flowtable_{route}"] < count


def check_forwarding(result, *, wan_vlan=False, wan_pppoe=False):
    check_matrix(result, wan_vlan=wan_vlan, wan_pppoe=wan_pppoe)
    assert result["modules"] == len(MODULES) + (len(PPP_MODULES) if wan_pppoe else 0)
    assert result["series_before"] == result["series_rebound"] == 513
    assert result["series_after"] == 257
    assert result["packets"] == 1292 + 513 * 10 + 6 * wan_vlan + 8 * wan_pppoe
    assert result["retained"] == 8
    assert result["token_first"] == 8192 and result["token_last"] == 24575
    assert result["token_blocked"] == 16320 and result["token_wake"] == 16319
    assert result["token_allocations"] == result["token_releases"] == 2 * (16384 + 1)
    assert result["added"] == result["replaced"] == result["after_removal"] == 2
    assert result["old_port_active"] == result["replacement_active"] == 0
    assert result["peer_before"] == result["neighbor_before"] == 2
    assert result["peer_remaining"] == 0 and result["peer_rebound"] == 2
    assert result["neighbor_after"] == 2 and result["original_after"] == 8
    return result


def verify(openwrt, qemu, ucode, ram_dir, wan_vlan=False, wan_pppoe=False, fit=None):
    target = virt_guest.Target(openwrt, fit)
    commands = transactions(
        target.firewall,
        ucode or target.staging / "hostpkg/bin/ucode",
        wan_vlan=wan_vlan,
        wan_pppoe=wan_pppoe,
    )
    with tempfile.TemporaryDirectory(dir=target.build / "tmp") as tmp:
        work = Path(tmp).resolve()
        packages, probe, tokens, modules = make_ramdisk(
            work, target, commands, wan_vlan=wan_vlan, wan_pppoe=wan_pppoe
        )
        results = check_forwarding(
            virt_guest.boot(target, qemu, work, ram_dir), wan_vlan=wan_vlan, wan_pppoe=wan_pppoe
        )
        return target.header | {
            "scope": "Linux software forwarding on isolated TAPs. No physical PPE or Wi-Fi.",
            "packages": packages,
            "peer_probe": probe,
            "token_probe": tokens,
            "modules": modules,
            "guest": results,
        }


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--openwrt", type=Path, required=True)
    cli.add_argument("--qemu", default="qemu-system-aarch64")
    cli.add_argument(
        "--fit",
        type=Path,
        help="Compare kernel and APK inputs with a trusted local FIT before boot",
    )
    cli.add_argument("--ucode", help="Host ucode executable, defaults to the staged version")
    cli.add_argument("--ram-dir", type=Path, help="Private temporary guest RAM, needs 256 MiB")
    cli.add_argument(
        "--wan-vlan", action="store_true", help="Use an isolated 802.1Q WAN on VLAN 201"
    )
    cli.add_argument(
        "--wan-pppoe", action="store_true", help="Use an isolated PPPoE session, MTU 1492"
    )
    print(json.dumps(verify(**vars(cli.parse_args())), indent=2))
