#!/usr/bin/env python3
"""Verify upstream wireless-macaddr.uc 4 RPCs (get, sync, release, list + owner_gone + reserved_set) and W1700K MLO integration in native ucode."""

import json
import re
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[2]
UCODE = (
    shutil.which("ucode")
    or str(ROOT / ".build/openwrt/staging_dir/hostpkg/bin/ucode")
    or str(Path.home() / ".local/bin/ucode")
)
NETIFD_DIR = ROOT / ".build/openwrt/package/network/config/wifi-scripts/files/lib/netifd"
HOSTAPD_UC = ROOT / ".build/openwrt/package/network/services/hostapd/files/hostapd.uc"


def write_allocator(tdp):
    phy_sys = tdp / "sys/class/ieee80211/phy0"
    phy_sys.mkdir(parents=True)
    (phy_sys / "index").write_text("0\n")
    (phy_sys / "macaddress").write_text("00:0c:43:26:60:00\n")
    (phy_sys / "address_mask").write_text("00:00:00:00:00:0f\n")
    (phy_sys / "addresses").write_text("")
    nl_stub = (
        "let netifd = { L_WARNING: 4, log: function() {} };\n"
        "const nl80211 = { 'const': { NL80211_IFTYPE_AP_VLAN: 4, NL80211_IFTYPE_MONITOR: 6, "
        "NL80211_IFTYPE_P2P_DEVICE: 10, NL80211_CMD_GET_INTERFACE: 5, NLM_F_DUMP: 0x300 }, "
        "error: function() { return null; }, request: function() { return []; } };"
    )
    mac_src = (
        (NETIFD_DIR / "wireless-macaddr.uc")
        .read_text()
        .replace("/sys/class/ieee80211/", f"{tdp}/sys/class/ieee80211/")
        .replace('import * as nl80211 from "nl80211";', nl_stub)
    )
    (tdp / "wireless-macaddr.uc").write_text(mac_src)
    shutil.copy2(NETIFD_DIR / "w1700k-mlo.uc", tdp / "w1700k-mlo.uc")


def helpers(source, names):
    functions = []
    for name in names.split():
        match = re.search(r"^function " + name + r"\([^\n]*\)\s*\{.*?^\}", source, re.M | re.S)
        assert match, name
        functions.append(match[0])
    return "\n".join(sorted(functions, key=source.index)) + "\n"


@unittest.skipUnless(
    Path(UCODE).is_file() and (NETIFD_DIR / "wireless-macaddr.uc").is_file(),
    "Requires prepared OpenWrt tree with host ucode and wireless-macaddr.uc",
)
class WifiMacaddrAllocatorTests(unittest.TestCase):
    def test_macaddr_allocator_rpcs_and_mlo_rename_and_owner_gone(self):
        with TemporaryDirectory() as td:
            tdp = Path(td)
            write_allocator(tdp)
            driver = tdp / "run_test.uc"
            driver.write_text("""
import * as macaddr from './wireless-macaddr.uc';
import { validate_device_list } from './w1700k-mlo.uc';

macaddr.reserved_set([ '00:0c:43:26:60:01' ]);

let mld = macaddr.macaddr_get({
    phy: 'phy0', owner: 'hostapd', name: 'ap-mld0', group: 'mld',
    ifname: 'ap-mld0', any_radio: true, num_global: 1
});
let link0 = macaddr.macaddr_get({
    phy: 'phy0', radio: 0, owner: 'hostapd', name: 'phy0.0#ap-mld0',
    group: 'phy0.0', ifname: 'ap-mld0', share: 'ap-mld0', num_global: 1
});
let link1 = macaddr.macaddr_get({
    phy: 'phy0', radio: 1, owner: 'hostapd', name: 'phy0.1#ap-mld0',
    group: 'phy0.1', ifname: 'ap-mld0', share: 'ap-mld0', num_global: 1
});

let sta = macaddr.macaddr_get({
    phy: 'phy0', radio: 2, owner: 'wpa_supplicant', name: 'sta0',
    group: 'phy0.2', ifname: 'sta0', num_global: 1
});

let sync_res = macaddr.macaddr_sync({
    owner: 'hostapd', group: 'mld',
    macaddr: {
        'ap-mld0': { phy: 'phy0', macaddr: mld.macaddr, any_radio: true }
    }
});
let listed1 = macaddr.macaddr_list({ phy: 'phy0' });

macaddr.macaddr_release({
    owner: 'hostapd', name: 'phy0.0#ap-mld0', to: 'phy0.0#ap-mld1', ifname: 'ap-mld1', share: 'ap-mld1'
});
macaddr.macaddr_release({
    owner: 'hostapd', name: 'phy0.1#ap-mld0', to: 'phy0.1#ap-mld1', ifname: 'ap-mld1', share: 'ap-mld1'
});
macaddr.macaddr_release({
    owner: 'hostapd', name: 'ap-mld0', to: 'ap-mld1', ifname: 'ap-mld1'
});
let mld_renamed = macaddr.macaddr_get({
    phy: 'phy0', owner: 'hostapd', name: 'ap-mld1', group: 'mld',
    ifname: 'ap-mld1', any_radio: true, num_global: 1
});

macaddr.owner_gone('wpa_supplicant');
let listed2 = macaddr.macaddr_list({ phy: 'phy0' });

let devices = {
    radio0: { config: { band: '2g', channel: '6', htmode: 'EHT20', country: 'US', disabled: 0 } },
    radio1: { config: { band: '5g', channel: '36', htmode: 'EHT160', country: 'US', disabled: 0 } },
    radio2: { config: { band: '6g', channel: '37', htmode: 'EHT320', country: 'US', disabled: 0 } },
};
let radio_idx = { radio0: 0, radio1: 1, radio2: 2 };
let mlo_ok = validate_device_list([ 'radio0', 'radio1', 'radio2' ], devices, radio_idx);
let mlo_bad = validate_device_list([ 'radio0', 'radio1' ], {
    ...devices,
    radio1: { config: { band: '5g', channel: '36', htmode: 'EHT320', country: 'US', disabled: 0 } }
}, radio_idx);

print(sprintf('%J', {
    mld, link0, link1, sta, sync_res,
    count_before: length(listed1.entries),
    reserved: listed1.reserved,
    renamed_kept_mac: mld_renamed.macaddr == mld.macaddr,
    sta_active_remaining: length(filter(listed2.entries, (e) => e.owner == 'wpa_supplicant' && !e.stale)),
    mlo_ok, mlo_bad
}));
""")
            r = subprocess.run([UCODE, str(driver)], capture_output=True, text=True, check=True)
            out = json.loads(r.stdout)
            self.assertTrue(out["mld"]["macaddr"])
            self.assertNotEqual(out["mld"]["macaddr"], "00:0c:43:26:60:01")
            self.assertNotEqual(out["sta"]["macaddr"], out["mld"]["macaddr"])
            self.assertNotEqual(out["sta"]["macaddr"], "00:0c:43:26:60:01")
            self.assertEqual(out["reserved"], ["00:0c:43:26:60:01"])
            self.assertEqual(out["sync_res"], {"refused": [], "removed": []})
            self.assertTrue(out["renamed_kept_mac"])
            self.assertEqual(out["sta_active_remaining"], 0)
            self.assertIsNone(out["mlo_ok"])
            self.assertIn("cannot use EHT320 on 5 GHz", out["mlo_bad"])

    def test_mld_transfer_and_rollback_with_shared_allocator(self):
        hostap = HOSTAPD_UC.read_text()
        if "function mld_address_transfers(" not in hostap:
            self.skipTest("Requires the TX8 r6 mainline port")
        share = NETIFD_DIR.parents[1] / "usr/share"
        with TemporaryDirectory() as path:
            temp = Path(path)
            write_allocator(temp)
            shutil.copy2(share / "ucode/wifi/mld-config.uc", temp / "mld-config.uc")
            common = helpers(
                (share / "hostap/common.uc").read_text(),
                """
                macaddr_args macaddr_release_defer macaddr_sync_args macaddr_sync
                macaddr_sync_defer macaddr_sync_entry radio_list_mask mld_prev_pass mld_prev_match
            """,
            )
            funcs = helpers(
                hostap,
                """
                mld_set_config mld_find_matching_config mld_rename_bss mld_add_bss
                mld_macaddr_get mld_macaddr_canonical mld_macaddr_reserve mld_macaddr_available
                mld_macaddr_state mld_sync_ownership mld_address_transfers mld_links_release
                mld_transaction_finish mld_transaction_rollback mld_transaction_activate
                mld_reject_concurrent_mutation phy_name bss_macaddr_name bss_mld_share
            """,
            )
            code = (
                Path(__file__)
                .with_name("mld_address_transfer.uc")
                .read_text()
                .replace("// INCLUDE_REAL_HELPERS", common + funcs)
            )
            (temp / "transfer.uc").write_text(code)
            result = subprocess.run(
                [UCODE, "transfer.uc"], capture_output=True, text=True, cwd=temp, timeout=30
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "MLD transaction and reservations passed")

    def test_hostapd_and_wireless_wire_all_four_macaddr_rpcs_and_mld_transactions(self):
        w_txt = (NETIFD_DIR / "wireless.uc").read_text()
        h_txt = HOSTAPD_UC.read_text()
        for rpc in (
            "macaddr_get",
            "macaddr_sync",
            "macaddr_release",
            "macaddr_list",
            "owner_gone",
            "validate_mlo_device_list",
        ):
            self.assertIn(rpc, w_txt)
        for fn in (
            "mld_macaddr_get",
            "bss_macaddr_get",
            "iface_macaddr_sync",
            "mld_links_release",
            "mld_transaction_activate",
            "mld_transaction_rollback",
            "mld_set_request",
            "mld_radio_matches",
            "mld_ssid_matches",
            "bss_check_mld",
        ):
            self.assertIn(fn, h_txt)


if __name__ == "__main__":
    unittest.main()
