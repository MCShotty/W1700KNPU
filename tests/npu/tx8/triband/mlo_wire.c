/* SPDX-License-Identifier: BSD-3-Clause
 * Exercise the patched hostapd station builder and its libnl encoder.
 * No network device or netlink socket is opened.
 */
#include "ap/ap_drv_ops.c"
#include "drivers/nl80211_copy.h"
#include <netlink/msg.h>
#include <netlink/attr.h>
#include <assert.h>
#include "wire-abi.h"

static struct sta_info client;
static unsigned observed, capacity, feature;

struct sta_info *ap_get_sta(struct hostapd_data *h, const u8 *mac)
{
	return &client;
}

static int send_link(void *priv, struct hostapd_sta_add_params *params)
{
	struct { struct { u64 flags2; } capa; } temp = {0}, *drv = &temp;
	int cmd = params->mld_link_sta ? NL80211_CMD_ADD_LINK_STA :
					 NL80211_CMD_SET_STATION;
	struct nl_msg *msg = nlmsg_alloc();
	struct nlattr *n;

	assert(msg);
	if (feature)
		drv->capa.flags2 = WPA_DRIVER_FLAGS2_W1700K_NSTR;

#include "encode.inc"

	n = nlmsg_find_attr(nlmsg_hdr(msg), 0, NL80211_ATTR_W1700K_NSTR);
	observed = n ? nla_get_u16(n) : 0;
	n = nlmsg_find_attr(nlmsg_hdr(msg), 0, NL80211_ATTR_MLD_CAPA_AND_OPS);
	capacity = n ? nla_get_u16(n) : 0;
	nlmsg_free(msg);
	return 0;
fail:
	nlmsg_free(msg);
	return -1;
}

int main(void)
{
	struct wpa_driver_ops ops = { .sta_add = send_link };
	struct hostapd_bss_config cfg = { .mld_ap = true };
	struct hostapd_data ap = { .conf = &cfg, .mld_link_id = 2, .driver = &ops };
	u8 mac[6] = {2,3,4,5,6,7};
	struct mld_link_info *link = &client.mld_info.links[2];
	int cases = 0;

	assert(NL80211_ATTR_W1700K_NSTR == KERNEL_NSTR_ATTR);
	assert(NL80211_EXT_FEATURE_W1700K_NSTR == KERNEL_NSTR_FEATURE);
	for (feature = 0; feature <= 1; feature++) {
		for (int partner = 0; partner <= 1; partner++) {
			for (int i = 0; i < 3; i++) {
				int rc;

				link->nstr_bitmap_len = i;
				link->nstr_bitmap[0] = 0x80;
				link->nstr_bitmap[1] = 0x10;
				client.mld_info.common_info.mld_capa = 0x1002;
				observed = capacity = 0;
				rc = hostapd_sta_add(&ap, mac, 1, 0, NULL, 0, 1,
						     NULL, NULL, NULL, 0, NULL, 0, NULL, 0,
						     NULL, 0, 0, 0, 0, 0, mac, partner,
						     0x181b, false);
				if (partner && !feature && i > 0) {
					assert(rc < 0);
				} else {
					unsigned expected = i == 1 ? BIT(7) : BIT(7) | BIT(12);

					assert(capacity == (partner && feature ? 0x1002 : 0));
					assert(!rc && observed == (partner && i ? expected : 0));
				}
				cases++;
			}
		}
	}
	printf("%d station-to-netlink encoding checks passed (attr %d, feature %d)\n",
	       cases, KERNEL_NSTR_ATTR, KERNEL_NSTR_FEATURE);
}
