// SPDX-License-Identifier: GPL-2.0-only
/* Initramfs PID 1 for the isolated QEMU virt smoke test only.
 * The TAPs have no host backend. All addresses are documentation ranges.
 * The host reads this guest's one-page report after power-off. No serial
 * driver, disk, physical device, network socket to the host or SSH is needed.
 */
#include "virt_forward.h"

/* Check traffic on the original ports again after each change to the
 * extra AP. Re-use the two live UDP tuples from the fw4 matrix. */
static void steady(int lan, int ap, int wan, unsigned stage)
{
	struct flow direct = { .port = 9200 };
	struct flow snat = { .routed = 1, .nat = 1, .port = 9204 };
	unsigned step = 32 + (stage - 1) * 2;

	inspect_hooks(stage);
	exchange(lan, ap, direct, step, 2);
	exchange(lan, wan, snat, step, 2);
}

static void fresh(int in, int ap, int wan, unsigned client, unsigned base)
{
	struct flow local = { .client = client, .port = base };
	struct flow out = { .client = client,
			    .routed = 1,
			    .nat = 1,
			    .tcp = 1,
			    .port = base + 1 };

	exchange(in, ap, local, 0, 32);
	exchange(in, wan, out, 0, 32);
}

/* This is separate from the driver load count. The caller uses private
 * objects. It has no association, device or firmware readiness state. */
static void check_tokens(void)
{
	const char *keys[] = { "first", "last", "blocked", "wake",
			       "allocations", "releases" };
	unsigned int data[6];
	int fd = open("/virt_tokens.ko", O_RDONLY);
	FILE *f;

	CHECK(fd >= 0 && !syscall(SYS_finit_module, fd, "", 0));
	close(fd);
	f = fopen("/sys/module/virt_tokens/parameters/results", "r");
	CHECK(f && fscanf(f, "%u,%u,%u,%u,%u,%u", &data[0], &data[1],
			  &data[2], &data[3], &data[4], &data[5]) == 6);
	fclose(f);
	for (unsigned i = 0; i < 6; i++)
		record("token_%s=%u\n", keys[i], data[i]);
}

/* Two clients share a port. Alternate their tuples and mix bridged UDP
 * with routed source NAT. The last tuple belongs to the unaffected client.
 * Linux software flowtable entries are independent of CDM4 leases. */
#define SERIES_PORT 15000
#define SERIES_COUNT 513

static void series(int lan, int ap, int wan, int retry)
{
	for (unsigned i = 0; i < SERIES_COUNT; i++) {
		struct flow flow = {
			.routed = !!(i & 2),
			.nat = !!(i & 2),
			.port = SERIES_PORT + i,
			.client = i & 1 ? 12 : 13,
		};

		exchange(lan, flow.routed ? wan : ap, flow, retry ? 8 : 0,
			 retry ? 2 : 8);
	}
}

static void check_series(const char *name, int retired)
{
	uint8_t state[SERIES_COUNT];
	unsigned active = 0;

	read_flows(SERIES_PORT, SERIES_COUNT, state);
	for (unsigned i = 0; i < SERIES_COUNT; i++) {
		int offloaded = state[i] == OFFLOADED;
		if (offloaded != !(retired && (i & 1))) {
			record("series %s tuple %u state %u\n", name, i, state[i]);
			finish(__LINE__);
		}
		active += offloaded;
	}
	record("series_%s=%u\n", name, active);
}

static void network(void)
{
	int lan, ap, wan, first, second;

	check_tokens();
	prepare_ports(&lan, &ap, &wan);
	forward_matrix(lan, ap, wan);

	first = tap("mld0");
	bring_up("mld0", 5);
	port("mld0");
	neighbor("br-lan", "192.0.2.4", 12);
	CHECK(!rules("/late.nft"));
	steady(lan, ap, wan, 1);
	fresh(first, ap, wan, 12, 9300);
	observe("added", 9300, 3, 1);

	second = tap("mld1");
	bring_up("mld1", 6);
	port("mld1");
	neighbor("br-lan", "192.0.2.5", 13);
	CHECK(!rules("/replace.nft"));
	CHECK(!close(first));
	steady(lan, ap, wan, 2);
	fresh(second, ap, wan, 13, 9400);
	observe("replaced", 9400, 3, 1);

	CHECK(!rules("/leave.nft"));
	CHECK(!close(second));
	steady(lan, ap, wan, 3);
	fresh(lan, ap, wan, 10, 9500);
	observe("after_removal", 9500, 3, 1);
	observe("retained", 9200, 0xff, 1);
	observe("old_port_active", 9300, 0, 0);
	observe("replacement_active", 9400, 0, 0);

	/* Learn two more peers on the same port. Retire only the first
	 * without taking its interface down or changing either table.
	 */
	fresh(lan, ap, wan, 12, 9600);
	fresh(lan, ap, wan, 13, 9700);
	observe("peer_before", 9600, 3, 1);
	observe("neighbor_before", 9700, 3, 1);
	series(lan, ap, wan, 0);
	check_series("before", 0);
	cleanup_peer();
	check_series("after", 1);
	observe("peer_remaining", 9600, 0, 0);
	observe("neighbor_after", 9700, 3, 1);
	observe("original_after", 9200, 0xff, 1);
	series(lan, ap, wan, 1);
	check_series("rebound", 0);
	fresh(lan, ap, wan, 12, 9800);
	observe("peer_rebound", 9800, 3, 1);
	record("packets=%u\n", packet_count);
}
