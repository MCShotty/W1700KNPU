// SPDX-License-Identifier: GPL-2.0-only
/* Test-only caller of the r6 peer cleanup API. Loaded once by the guest
 * after conntrack reports offload. The caller supplies no flow state.
 */
#include <linux/etherdevice.h>
#include <linux/module.h>
#include <linux/of.h>
#include <net/netfilter/nf_flow_table.h>

static int __init virt_peer_init(void)
{
	const u8 tap_mac[ETH_ALEN] = { 2, 0, 0, 0, 0, 3 };
	u8 peers[][ETH_ALEN] = {
		{ 2, 0, 0, 0, 0, 99 }, /* no match */
		{ 2, 0, 0, 0, 0, 12 },
	};
	const char *name = "eth0";
	struct net_device *tap, *sta, *port;
	int ret = -ENODEV;

	if (!of_machine_is_compatible("linux,dummy-virt"))
		return -ENODEV;
	tap = dev_get_by_name(&init_net, "eth0");
	if (!tap)
		return -ENODEV;
	if (!netif_is_bridge_port(tap) || tap->addr_len != ETH_ALEN ||
	    !ether_addr_equal_unaligned(tap->dev_addr, tap_mac))
		goto out;

	/* The Wi-Fi test uses the associated station's real guest address.
	 * The Ethernet test puts three simulated peers on the same TAP.
	 */
	sta = dev_get_by_name(&init_net, "wlan1");
	if (sta) {
		if (sta->addr_len != ETH_ALEN) {
			dev_put(sta);
			goto out;
		}
		memcpy(peers[1], sta->dev_addr, ETH_ALEN);
		name = "wlan0";
		dev_put(sta);
	}
	port = dev_get_by_name(&init_net, name);
	if (port) {
		if (netif_is_bridge_port(port)) {
			nf_flow_table_cleanup_peer(port, peers, ARRAY_SIZE(peers));
			ret = 0;
		}
		dev_put(port);
	}
out:
	dev_put(tap);
	return ret;
}

module_init(virt_peer_init);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("W1700K isolated flowtable peer cleanup test");
