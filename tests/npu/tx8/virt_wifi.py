"""Run disconnected mac80211_hwsim AP/client tests with the actual r6 APKs.

Use a trusted local OpenWrt build. The extra hwsim module and the two
regulatory fixtures exist only inside test initramfs images. The VM has no
network adapter. Never install the fixture configuration on a real radio.
The associated station exchanges bridged and routed IP packets with private
TAPs in the VM. Add --wan-pppoe and/or --wan-vlan for PPPoE and VLAN 201
inside the guest. No physical MT7996, PPE or NPU is present.
"""

import argparse
import json
import shutil
import tempfile
from pathlib import Path

import check_offload_build as checks
import virt_guest
import virt_net
from verify_port import digest

MODULES = (
    "cmac",
    "hmac",
    "drbg",
    "libsha512",
    "sha512",
    "compat",
    "cfg80211",
    "mac80211",
    *virt_net.FLOW_MODULES,
)
PACKAGES = (
    "kmod-crypto-cmac",
    "kmod-crypto-hmac",
    "kmod-crypto-rng",
    "kmod-crypto-sha512",
    "kmod-cfg80211",
    "kmod-mac80211",
    "wireless-regdb",
    "libc",
    "libgcc1",
    "libnl-tiny1",
    "libopenssl3",
    "libjson-c5",
    "libubox20261127",
    "libubus20261123",
    "libblobmsg-json20261127",
    "libucode20261009",
    "libudebug",
    "ubusd",
    "iw",
    "wpad-openssl",
    "ucode",
    "ucode-mod-nl80211",
)
PACKAGES += tuple(p for p in virt_net.FLOW_PACKAGES if p not in PACKAGES)

# Deliver replies to the station's AF_PACKET socket only. This additional
# table is entirely inside the VM and separate from both fw4 families.
STATION = """table inet station {
    counter replies {}
    chain rx {
        type filter hook prerouting priority raw; policy accept;
        iifname "wlan1" meta l4proto { udp, tcp } counter name "replies"
        iifname "wlan1" drop
    }
}
"""

KBUILD = """obj-m += mac80211_hwsim.o
mac80211_hwsim-y := mac80211_hwsim_main.o mac80211_hwsim_nan.o
NOSTDINC_FLAGS += -I$(BACKPORTS)/backport-include -I$(BACKPORTS)/backport-include/uapi
NOSTDINC_FLAGS += -I$(BACKPORTS)/include -I$(BACKPORTS)/include/uapi
NOSTDINC_FLAGS += -include $(BACKPORTS)/backport-include/backport/backport.h
ccflags-y += -DCPTCFG_MAC80211_HWSIM_MODULE=1
"""


def simulator(target, work):
    """Build only an out-of-tree simulator against the selected kernel and backports."""
    module = work / "hwsim"
    module.mkdir()
    sources = target.wireless / "drivers/net/wireless/virtual"
    for path in sources.glob("mac80211_hwsim*.[ch]"):
        shutil.copyfile(path, module / path.name)
    (module / "Makefile").write_text(KBUILD)
    symbols = target.kernel.parent / "symvers/mac80211.regular.symvers"
    virt_guest.build_module(
        target,
        module,
        f"BACKPORTS={target.wireless.resolve()}",
        f"KBUILD_EXTRA_SYMBOLS={symbols.resolve(strict=True)}",
    )
    return module / "mac80211_hwsim.ko"


def config(work, country, links, *, sae=False):
    # Both virtual locations use the same packaged regulatory.db.
    # Request all three bands in both cases. hostapd must respect NO_IR.
    akm = "SAE-EXT-KEY" if sae else "OWE"
    pwe = "sae_pwe=1\n" if sae else ""
    beacon = "beacon_prot=1\n" if sae else ""
    files = {
        "links": str(links),
        "supp.conf": f"""ctrl_interface=/run/wpa
country={country}
{pwe}network={{
    ssid="lab-r6-mld"
    key_mgmt={akm}
    ieee80211w=2
    scan_freq=2412 5180 5975
}}
""",
    }
    for i, (mode, channel, extra) in enumerate(
        (("g", 1, ""), ("a", 36, "ieee80211ac=1\n"), ("a", 5, "op_class=131\n"))
    ):
        files[f"link{i}.conf"] = f"""interface=wlan0
driver=nl80211
ctrl_interface=/run/hostapd
ssid=lab-r6-mld
country_code={country}
ieee80211d=1
hw_mode={mode}
channel={channel}
{extra}ieee80211n=1
ieee80211ax=1
ieee80211be=1
wmm_enabled=1
mld_ap=1
mld_link_id={i}
wpa=2
wpa_key_mgmt={akm}
{pwe}{beacon}rsn_pairwise=CCMP
ieee80211w=2
"""
    if sae:
        # Only PID 1 creates the test password. Leave the network block
        # open until the guest completes it with that transient value.
        files["sae"] = "1"
        files["supp.conf"] = files["supp.conf"].rstrip().removesuffix("}")
    for name, text in files.items():
        (work / name).write_text(text)
    return {name: work / name for name in files}


def check_links(result, links, *, sae=False, wan_vlan=False, wan_pppoe=False):
    assert result["sae_ext_key"] == int(sae)
    assert result["modules"] == len(MODULES) + (len(virt_net.PPP_MODULES) if wan_pppoe else 0)
    assert result["active_mask"] == (1 << links) - 1
    assert result["ap_enabled"] == links and result["no_ir"] == 3 - links
    assert result["frames_each_way"] == 96 and result["batch_each_way"] == 8
    virt_net.check_matrix(result, wan_vlan=wan_vlan, wan_pppoe=wan_pppoe)
    assert result["packets"] == 960 + 6 * wan_vlan + 8 * wan_pppoe
    assert result["station_replies"] == result["packets"] // 2
    assert result["retry_bridged"] == 0 and result["retry_routed"] == 1
    assert result["radio_peer_remaining"] == 0
    assert result["rejoin_packets"] == 64
    assert result["rejoin_bridged"] == 0 and result["rejoin_routed"] == 1
    expected = {
        "radio_peer_remaining",
        "rejoin_packets",
        "rejoin_bridged",
        "rejoin_routed",
        "modules",
        "active_mask",
        "ap_enabled",
        "no_ir",
        "sae_ext_key",
        "frames_each_way",
        "batch_each_way",
        "disabled",
        "enabled",
        "fw4",
        "refused",
        "packets",
        "station_replies",
        "retry_bridged",
        "retry_routed",
        "control_routed",
        "control_bridged",
        "flowtable_routed",
        "flowtable_bridged",
    }
    # Background traffic such as IPv6 neighbor discovery shares these
    # counters. Even if every extra frame used one link, each active link
    # must account for actual data in each direction and each phase.
    for stage, frames in (
        ("", result["frames_each_way"]),
        ("forward_", result["packets"] // 2),
        ("rejoin_", result["rejoin_packets"] // 2),
    ):
        for role in ("ap", "client"):
            prefix = [f"{stage}{role}_link{i}" for i in range(links)]
            assert all(result[n + "_bytes"] > 0 for n in prefix)
            packets = [result[n + "_packets"] for n in prefix]
            extra = sum(packets) - frames
            assert 0 <= extra < min(packets), (stage, role, packets, extra)
            expected.update(name + field for name in prefix for field in ("_packets", "_bytes"))
    if wan_pppoe:
        expected.update(virt_net.PPP_RESULTS)
    if wan_vlan:
        expected.update(("wan_vlan", "rejected_tags", "after_tag_checks"))
    assert result["window_us"] >= 100_000
    expected.add("window_us")
    for link in range(links):
        for unit in ("packets", "bytes"):
            name = f"window_link{link}_{unit}"
            assert 0 < result[name] <= result[f"ap_link{link}_{unit}"]
            expected.add(name)
    assert set(result) == expected


def verify(openwrt, qemu, ram_dir, ucode=None, wan_vlan=False, wan_pppoe=False, fit=None):
    target = virt_guest.Target(openwrt, fit)
    commands = virt_net.transactions(
        target.firewall,
        ucode or target.staging / "hostpkg/bin/ucode",
        wan_vlan=wan_vlan,
        wan_pppoe=wan_pppoe,
    )
    commands["station"] = STATION
    commands["station-counter"] = "list counter inet station replies\n"
    with tempfile.TemporaryDirectory(dir=target.build / "tmp") as tmp:
        work = Path(tmp).resolve()
        root = work / "packages"
        root.mkdir()
        rules = virt_net.write_rules(work, commands, wan_vlan=wan_vlan, wan_pppoe=wan_pppoe)
        probe = virt_guest.peer_probe(target, work)
        rules[probe.name] = probe
        packages = PACKAGES + (virt_net.PPP_PACKAGES if wan_pppoe else ())
        versions = checks.unpack(target.build, root, packages)
        for name in versions.keys() & target.checked["package_versions"].keys():
            assert versions[name] == target.checked["package_versions"][name]
        modules = MODULES + (virt_net.PPP_MODULES if wan_pppoe else ())
        paths = [f"lib/modules/{target.version}/{name}.ko" for name in modules]
        for name in ("mac80211", "cfg80211"):
            path = root / f"lib/modules/{target.version}/{name}.ko"
            assert digest(path) == target.checked["modules"][name]["apk_module_sha256"]

        # Run the packaged daemons directly with small deterministic AP and
        # client configs. There is no netifd, board EEPROM or AP RPC simulator.
        files = [
            "lib/firmware/regulatory.db",
            "sbin/ubusd",
            "usr/bin/ucode",
            "usr/lib/ucode/nl80211.so",
            "usr/sbin/hostapd",
            "usr/sbin/wpa_supplicant",
            "usr/sbin/iw",
            "usr/sbin/nft",
        ]
        for folder in ("lib", "usr/lib"):
            files.extend(
                sorted(
                    str(f.relative_to(root))
                    for f in (root / folder).glob("*.so*")
                    if not f.name.startswith("ld-musl-")
                )
            )
        sampler = work / "tx8_mlo_stats.uc"
        shutil.copyfile(checks.ROOT / "tools" / sampler.name, sampler)
        module = simulator(target, work)
        scenarios = {}
        for method in ("owe", "sae_ext_key"):
            sae = method == "sae_ext_key"
            scenarios[method] = {}
            for country, links in (("US", 2), ("SA", 3)):
                extra = config(work, country, links, sae=sae)
                extra.update(rules)
                extra.update({sampler.name: sampler, module.name: module})
                virt_guest.ramdisk(
                    target,
                    work,
                    Path(__file__).with_suffix(".c"),
                    paths,
                    files,
                    extra,
                    runtime_dirs=("etc", "run", "var", "var/run", "var/run/ubus"),
                )
                # Keep host scheduling jitter out of the association deadlines.
                result = virt_guest.boot(
                    target, qemu, work, ram_dir, virtual_time=True, anonymous=sae
                )
                check_links(result, links, sae=sae, wan_vlan=wan_vlan, wan_pppoe=wan_pppoe)
                scenarios[method][country] = result
        return target.header | {
            "scope": "Software radios with round-robin link selection. No MT7996 or hardware offload.",
            "simulator": digest(module),
            "peer_probe": digest(probe),
            "regulatory_db": digest(root / "lib/firmware/regulatory.db"),
            "wpad": digest(root / "usr/sbin/wpad"),
            "packages": versions,
            "guest": scenarios,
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
    cli.add_argument(
        "--ram-dir", type=Path, help="OWE guest RAM, 256 MiB. SAE always uses anonymous memory."
    )
    cli.add_argument(
        "--wan-vlan", action="store_true", help="Use an isolated 802.1Q WAN on VLAN 201"
    )
    cli.add_argument(
        "--wan-pppoe", action="store_true", help="Use an isolated PPPoE session, MTU 1492"
    )
    print(json.dumps(verify(**vars(cli.parse_args())), indent=2))
