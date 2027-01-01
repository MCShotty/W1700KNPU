// SPDX-License-Identifier: GPL-2.0-only
/* Kbuild fixture only. Start with a direct route and a registered TC
 * callback. Use the actual flow dissector, action builder, block dispatch
 * and Airoha replacement path, without installing a kernel module.
 */
#include "net/core/flow_offload.c"
#include "net/netfilter/nf_flow_table_offload.c"

/* Low three bits select the existing egress or NAT fixture. The two
 * independent flags below add a real ingress tuple in wire order. */
#define WAN_VLAN BIT(3)
#define WAN_PPPOE BIT(4)

struct airoha_ppe_dev;
extern int airoha_ppe_setup_tc_block_cb(struct airoha_ppe_dev *dev, void *data);

static int test_block(enum tc_setup_type type, void *data, void *priv)
{
	if (type != TC_SETUP_CLSFLOWER)
		return -EOPNOTSUPP;
	return airoha_ppe_setup_tc_block_cb(priv, data);
}

int test_route(struct airoha_ppe_dev *ppe, int ipv6, int bridge, int dir,
	       u8 dscp, u32 priority, u8 proto, unsigned int encap);

int test_route(struct airoha_ppe_dev *ppe, int ipv6, int bridge, int dir,
	       u8 dscp, u32 priority, u8 proto, unsigned int encap)
{
	static struct nf_flowtable_type type;
	static struct nf_flowtable table;
	static struct flow_block_cb cb;
	static struct flow_offload flow;
	struct flow_offload_work work = { .flow = &flow, .flowtable = &table };
	struct flow_offload_tuple *tuple = &flow.tuplehash[dir].tuple;
	struct flow_offload_tuple *other = &flow.tuplehash[!dir].tuple;
	struct flow_offload_tuple *orig = &flow.tuplehash[0].tuple;
	struct flow_offload_tuple *reply = &flow.tuplehash[1].tuple;
	const u8 src[] = { 2, 16, 1, 2, 3, 4 };
	const u8 dst[] = { 2, 3, 4, 5, 6, 7 };
	struct nf_flow_rule *rule;
	bool vlan = encap & WAN_VLAN;
	bool pppoe = encap & WAN_PPPOE;

	type.action = ipv6 ? nf_flow_rule_route_ipv6 : nf_flow_rule_route_ipv4;
	type.family = bridge ? NFPROTO_BRIDGE : NFPROTO_INET;
	table.type = &type;
	INIT_LIST_HEAD(&table.flow_block.cb_list);
	cb.cb = test_block;
	cb.cb_priv = ppe;
	list_add(&cb.list, &table.flow_block.cb_list);

	memset(&flow, 0, sizeof(flow));
	flow.priority = priority;
	orig->xmit_type = reply->xmit_type = FLOW_OFFLOAD_XMIT_DIRECT;
	tuple->out.hw_ifidx = tuple->out.ifidx = other->iifidx = 11;
	tuple->iifidx = 17;
	orig->dscp = reply->dscp = dscp;
	orig->l3proto = reply->l3proto = ipv6 ? AF_INET6 : AF_INET;
	orig->l4proto = reply->l4proto = proto;
	reply->dir = FLOW_OFFLOAD_DIR_REPLY;
	if (ipv6) {
		orig->src_v6 = (struct in6_addr)IN6ADDR_LOOPBACK_INIT;
		orig->src_v6.s6_addr32[0] = htonl(0x20010db8);
		orig->dst_v6 = orig->src_v6;
		orig->dst_v6.s6_addr32[3] = htonl(2);
		reply->src_v6 = orig->dst_v6;
		reply->dst_v6 = orig->src_v6;
	} else {
		orig->src_v4.s_addr = reply->dst_v4.s_addr = htonl(0xc0000201);
		orig->dst_v4.s_addr = reply->src_v4.s_addr = htonl(0xc6336402);
	}
	orig->src_port = reply->dst_port = htons(45000);
	orig->dst_port = reply->src_port = htons(443);
	ether_addr_copy(tuple->out.h_source, src);
	ether_addr_copy(tuple->out.h_dest, dst);
	if (vlan) {
		tuple->encap[0].proto = htons(ETH_P_8021Q);
		tuple->encap[0].id = 201;
		tuple->encap_num++;
	}
	if (pppoe) {
		tuple->encap[tuple->encap_num].proto = htons(ETH_P_PPP_SES);
		tuple->encap[tuple->encap_num].id = 42;
		tuple->encap_num++;
	}
	encap &= ~(WAN_VLAN | WAN_PPPOE);
	if (encap == 3) {
		reply->dst_v4.s_addr = htonl(0xcb007163);
		reply->dst_port = htons(56789);
		set_bit(NF_FLOW_SNAT, &flow.flags);
	} else if (encap == 4) {
		reply->src_v4.s_addr = htonl(0xcb007163);
		reply->src_port = htons(56789);
		set_bit(NF_FLOW_DNAT, &flow.flags);
	} else if (encap) {
		other->encap_num = 1;
		other->encap[0].proto = htons(encap == 1 ? ETH_P_8021Q : ETH_P_PPP_SES);
		other->encap[0].id = 24;
	}

	rule = nf_flow_offload_rule_alloc(&init_net, &work, dir);
	if (!rule)
		return -EINVAL;
	if (vlan || pppoe) {
		const struct flow_action_entry *entry;
		unsigned int i, pops = 0;

		/* The Linux rule matches the outer VLAN and removes it.
		 * Its inner network protocol is already IP. No WAN header
		 * should be added to the selected Wi-Fi destination. */
		if (flow_rule_match_key(rule->rule, FLOW_DISSECTOR_KEY_VLAN) != vlan ||
		    (vlan && (rule->match.key.vlan.vlan_id != 201 ||
			      rule->match.key.vlan.vlan_tpid != htons(ETH_P_8021Q))) ||
		    rule->match.key.basic.n_proto != htons(ipv6 ? ETH_P_IPV6 : ETH_P_IP))
			return -EINVAL;
		flow_action_for_each(i, entry, &rule->rule->action) {
			if (entry->id == FLOW_ACTION_PPPOE_PUSH ||
			    entry->id == FLOW_ACTION_VLAN_PUSH)
				return -EINVAL;
			pops += entry->id == FLOW_ACTION_VLAN_POP;
		}
		if (pops != vlan)
			return -EINVAL;
	}
	/* The guest is discarded after each case, including rule storage. */
	return flow_offload_tuple_add(&work, rule, dir);
}
