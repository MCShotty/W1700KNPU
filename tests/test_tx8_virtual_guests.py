"""Fast failure controls for optional QEMU guest receipts, without a VM or root."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "npu/tx8"))
import virt_guest
import virt_net
import virt_wifi


def over_pppoe(receipt):
    return receipt | {
        "modules": receipt["modules"] + 4,
        "wan_pppoe": 42,
        "wan_mtu": 1492,
        "mtu_control_replies": 2,
        "mtu_flowtable_replies": 2,
        "mtu_enabled": 10,
        "mtu_disabled": 0,
        "packets": receipt["packets"] + 8,
    }


class VirtualGuests(unittest.TestCase):
    def test_invalid_exit_or_abi_never_qualifies(self):
        prefix = virt_guest.MARKER + b"kernel=6.18.71\nmachine=aarch64\n"
        for data in (
            b"no guest",
            prefix + b"FAIL line=10\n",
            prefix + b"packets=12\n",
            prefix + b"packets=10\npackets=12\nPASS\n",
            prefix.replace(b"aarch64", b"other") + b"PASS\n",
            prefix.replace(b"6.18.71", b"6.18.69") + b"PASS\n",
        ):
            with self.subTest(data=data), self.assertRaises((ValueError, AssertionError)):
                virt_guest.read_report(data, "6.18.71")
        page = b"\x00" * 17 + prefix + b"frames=96\nPASS\n\x00"
        self.assertEqual(virt_guest.read_report(page, "6.18.71"), {"frames": 96})

    def test_flowtable_requires_observed_bypass_and_retirement(self):
        result = {
            "modules": len(virt_net.MODULES),
            "token_first": 8192,
            "token_last": 24575,
            "token_allocations": 32770,
            "token_releases": 32770,
            "token_blocked": 16320,
            "token_wake": 16319,
            "disabled": 0,
            "control_routed": 192,
            "control_bridged": 128,
            "enabled": 10,
            "flowtable_routed": 15,
            "flowtable_bridged": 10,
            "refused": 2,
            "fw4": 8,
            "added": 2,
            "replaced": 2,
            "after_removal": 2,
            "retained": 8,
            "old_port_active": 0,
            "replacement_active": 0,
            "series_before": 513,
            "series_after": 257,
            "series_rebound": 513,
            "packets": 6422,
            "peer_before": 2,
            "neighbor_before": 2,
            "peer_remaining": 0,
            "peer_rebound": 2,
            "neighbor_after": 2,
            "original_after": 8,
        }
        self.assertEqual(virt_net.check_forwarding(result), result)
        tagged = result | {
            "wan_vlan": 201,
            "packets": 6428,
            "rejected_tags": 6,
            "after_tag_checks": 10,
        }
        self.assertEqual(virt_net.check_forwarding(tagged, wan_vlan=True), tagged)
        for vlan, base in ((False, result), (True, tagged)):
            ppp = over_pppoe(base)
            self.assertEqual(virt_net.check_forwarding(ppp, wan_vlan=vlan, wan_pppoe=True), ppp)
            with self.assertRaises(AssertionError):
                virt_net.check_forwarding(ppp, wan_vlan=vlan)
            for key in (
                "wan_mtu",
                "wan_pppoe",
                "mtu_control_replies",
                "mtu_flowtable_replies",
                "mtu_enabled",
                "mtu_disabled",
                "modules",
                "packets",
            ):
                with self.subTest(key=key, vlan=vlan), self.assertRaises(AssertionError):
                    virt_net.check_forwarding(
                        ppp | {key: ppp[key] + 1}, wan_vlan=vlan, wan_pppoe=True
                    )
        with self.assertRaises(AssertionError):
            virt_net.check_forwarding(tagged)
        for field, bad in (
            ("wan_vlan", 0),
            ("packets", 6422),
            ("rejected_tags", 5),
            ("after_tag_checks", 9),
        ):
            with self.subTest(field=field), self.assertRaises(AssertionError):
                virt_net.check_forwarding(tagged | {field: bad}, wan_vlan=True)
        for name, bad in (
            ("token_first", 0),
            ("token_last", 24576),
            ("token_allocations", 16384),
            ("token_releases", 32769),
            ("token_blocked", 16384),
            ("token_wake", 16320),
            ("flowtable_routed", 192),
            ("flowtable_bridged", 128),
            ("flowtable_bridged", 0),
            ("refused", 1),
            ("retained", 7),
            ("old_port_active", 1),
            ("replacement_active", 1),
            ("packets", 6421),
            ("series_before", 512),
            ("series_after", 256),
            ("series_after", 258),
            ("series_rebound", 512),
            ("peer_remaining", 1),
            ("peer_rebound", 1),
            ("neighbor_after", 0),
            ("original_after", 7),
        ):
            with self.subTest(field=name), self.assertRaises(AssertionError):
                virt_net.check_forwarding(result | {name: bad})

    def test_negotiated_mask_is_not_traffic(self):
        for links in (2, 3):
            result = {
                "modules": len(virt_wifi.MODULES),
                "ap_enabled": links,
                "disabled": 0,
                "enabled": 10,
                "refused": 2,
                "control_routed": 192,
                "control_bridged": 128,
                "flowtable_routed": 15,
                "flowtable_bridged": 10,
                "fw4": 8,
                "packets": 960,
                "station_replies": 480,
                "radio_peer_remaining": 0,
                "rejoin_packets": 64,
                "rejoin_bridged": 0,
                "rejoin_routed": 1,
                "retry_bridged": 0,
                "retry_routed": 1,
                "sae_ext_key": 0,
                "active_mask": (1 << links) - 1,
                "no_ir": 3 - links,
                "frames_each_way": 96,
                "batch_each_way": 8,
                "window_us": 100678,
            }
            for i in range(links):
                result[f"window_link{i}_packets"] = 8
                result[f"window_link{i}_bytes"] = 512
            for role in ("ap", "client"):
                for i in range(links):
                    result[f"{role}_link{i}_packets"] = 96 // links
                    result[f"{role}_link{i}_bytes"] = 24240
                    result[f"forward_{role}_link{i}_packets"] = 480 // links
                    result[f"forward_{role}_link{i}_bytes"] = 88020
                    result[f"rejoin_{role}_link{i}_packets"] = (32 + i) // links
                    result[f"rejoin_{role}_link{i}_bytes"] = 7500
            virt_wifi.check_links(result, links)
            virt_wifi.check_links(result | {"sae_ext_key": 1}, links, sae=True)
            tagged = result | {
                "wan_vlan": 201,
                "packets": 966,
                "station_replies": 483,
                "rejected_tags": 6,
                "after_tag_checks": 10,
            }
            for role in ("ap", "client"):
                for i in range(links):
                    tagged[f"forward_{role}_link{i}_packets"] = (483 + i) // links
            virt_wifi.check_links(tagged, links, wan_vlan=True)
            for vlan, base in ((False, result), (True, tagged)):
                ppp = over_pppoe(base)
                replies = ppp["station_replies"] = base["station_replies"] + 4
                for role in ("ap", "client"):
                    for i in range(links):
                        ppp[f"forward_{role}_link{i}_packets"] = (replies + i) // links
                virt_wifi.check_links(ppp, links, wan_vlan=vlan, wan_pppoe=True)
                with self.assertRaises(AssertionError):
                    virt_wifi.check_links(
                        ppp | {"station_replies": replies - 1}, links, wan_vlan=vlan, wan_pppoe=True
                    )
                with self.assertRaises(AssertionError):
                    virt_wifi.check_links(
                        ppp | {"mtu_flowtable_replies": 1}, links, wan_vlan=vlan, wan_pppoe=True
                    )
            for key, bad in (
                ("station_replies", 480),
                ("rejected_tags", 0),
                ("after_tag_checks", 0),
            ):
                with self.subTest(key=key), self.assertRaises(AssertionError):
                    virt_wifi.check_links(tagged | {key: bad}, links, wan_vlan=True)
            with self.assertRaises(AssertionError):
                virt_wifi.check_links(result, links, sae=True)
            for field, value in result.items():
                with self.subTest(links=links, field=field), self.assertRaises(AssertionError):
                    virt_wifi.check_links(result | {field: 0 if value else 1}, links)
            for key, bad in (
                ("window_us", 99999),
                ("window_link0_packets", 99),
                ("window_link1_bytes", 24241),
            ):
                with self.subTest(key=key), self.assertRaises(AssertionError):
                    virt_wifi.check_links(result | {key: bad}, links)
            # A single neighbor solicitation on an otherwise idle link
            # cannot establish that this link carried a test frame.
            more = result | {"ap_link0_packets": 96 // links + 1}
            virt_wifi.check_links(more, links)
            with self.assertRaises(AssertionError):
                virt_wifi.check_links(more | {"ap_link1_packets": 96 // links * 2}, links)
            with self.assertRaises(AssertionError):
                virt_wifi.check_links(result | {"ap_link0_packets": 1}, links)
            with self.assertRaises(AssertionError):
                virt_wifi.check_links(result | {"forward_client_link0_packets": 1}, links)
            with self.assertRaises(AssertionError):
                virt_wifi.check_links(result | {"station_replies": 481}, links)
            with self.assertRaises(AssertionError):
                virt_wifi.check_links(result | {f"ap_link{links}_packets": 1}, links)


if __name__ == "__main__":
    unittest.main()
