// SPDX-License-Identifier: GPL-2.0-only
/* ARM64 Kbuild fixture. Never installed as a module. */

#include <linux/etherdevice.h>
#include <linux/if_bridge.h>
#include <linux/module.h>
#include <linux/mdio.h>
#include <linux/phylink.h>
#include <linux/regmap.h>
#include <linux/gpio/driver.h>
#include <net/dsa.h>
#include <net/pkt_cls.h>
#include "drivers/net/dsa/mt7530.h"
#include "net/dsa/switch.h"
#include "selection.inc"

/* Keep only the timer in scope when the other port leaves the bridge.
 * The driver is the original ARM64 Kbuild object, including register packing. */
int mt7530_set_ageing_time(struct dsa_switch *, unsigned int);
static int fail;
static int dsa_port_notify(struct dsa_port *dp, int event,
			   struct dsa_notifier_ageing_time_info *info)
{
	if (event != DSA_NOTIFIER_AGEING_TIME || fail)
		return -EIO;
	return dsa_switch_ageing_time(dp->ds, info);
}

#define dsa_port_clear_brport_flags(dp) ((void)(dp))
#define dsa_port_set_state_now(dp, state, fast) ((void)(dp))
#define dsa_port_reset_vlan_filtering(dp, br) ((void)(dp))
int dsa_port_ageing_time(struct dsa_port *dp, clock_t ageing_clock);
#include "port.inc"

static const struct dsa_switch_ops ops = {
	.set_ageing_time = mt7530_set_ageing_time,
};
static struct mt7530_priv priv;
static struct dsa_switch_tree tree;
static struct dsa_switch chip, other;
static struct dsa_port a, b, distant;

u64 exercise(u32 old_ms, u32 peer_ms, u32 clock, int leave, int reject);
u64 exercise(u32 old_ms, u32 peer_ms, u32 clock, int leave, int reject)
{
	int rc;

	/* MMIO regmap token handled by the emulator. */
	priv.regmap = (void *)0x1800000;
	chip.priv = &priv;
	chip.ops = &ops;
	chip.dst = &tree;
	chip.ageing_time_min = 2000;
	chip.ageing_time_max = (AGE_CNT_MAX + 1) * (AGE_UNIT_MAX + 1) * 1000;

	INIT_LIST_HEAD(&tree.ports);
	a.ds = b.ds = &chip;
	/* The second chip belongs to the same tree. */
	distant.ds = &other;
	a.ageing_time = old_ms;
	b.ageing_time = peer_ms;
	distant.ageing_time = 2000;
	list_add(&a.list, &tree.ports);
	list_add(&b.list, &tree.ports);
	list_add(&distant.list, &tree.ports);

	if (leave)
		dsa_port_switchdev_unsync_attrs(&b, (struct dsa_bridge){});
	fail = reject;
	rc = dsa_port_ageing_time(&a, clock);
	return ((u64)(u32)rc << 32) | a.ageing_time;
}
