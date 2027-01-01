// SPDX-License-Identifier: GPL-2.0-only
/* Init for the private QEMU mac80211_hwsim guest. No host or physical NIC. */
#include "virt_forward.h"
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <sys/random.h>
#include <sys/un.h>

#define FRAMES 96
#define BATCH 8
#define LINKS 3
#define PROTOCOL 0x88b5 /* Local experimental EtherType */

struct stats {
	unsigned long long bytes, packets;
};

struct endpoint {
	char name[IFNAMSIZ];
	int fd;
	uint8_t mac[6];
	struct sockaddr_ll ll;
	struct stats before[LINKS];
};

static int run(const char *log, int wait, char *const command[])
{
	int status;
	pid_t pid = fork();

	CHECK(pid >= 0);
	if (!pid) {
		int fd = open(log, O_CREAT | O_WRONLY | O_TRUNC, 0600);

		if (fd < 0 || dup2(fd, 1) < 0 || dup2(fd, 2) < 0)
			_exit(125);
		execv(command[0], command);
		_exit(126);
	}
	if (!wait)
		return pid;
	CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
	return WEXITSTATUS(status);
}

#define RUN(log, wait, ...) run(log, wait, (char *[]){ __VA_ARGS__, NULL })

static int events(const char *path, const char *message)
{
	char buf[32768], *p;
	int fd = open(path, O_RDONLY);
	int n, count = 0;

	if (fd < 0)
		return 0;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	CHECK(n >= 0 && n < (int)sizeof(buf) - 1);
	buf[n] = 0;
	p = buf;
	while ((p = strstr(p, message))) {
		count++;
		p += strlen(message);
	}
	return count;
}

/* VM-only network material. Generate inside PID 1 and keep in guest RAM. */
static void sae_config(void)
{
	const char *names[] = { "/link0.conf", "/link1.conf", "/link2.conf",
				"/supp.conf" };
	unsigned char r[16];
	char secret[33];
	CHECK(getrandom(r, sizeof(r), 0) == sizeof(r));
	for (unsigned i = 0; i < sizeof(r); i++)
		snprintf(secret + 2 * i, 3, "%02x", r[i]);
	for (unsigned i = 0; i < 4; i++) {
		FILE *f = fopen(names[i], "a");
		CHECK(f);
		if (i == 3)
			CHECK(fprintf(f, "    sae_password=\"%s\"\n}\n",
				      secret) > 0);
		else
			CHECK(fprintf(f, "sae_password=%s\n", secret) > 0);
		CHECK(!fclose(f));
	}
}

/* Talk only to the guest supplicant. Keep the control response out
 * of the report, which contains numeric checks and counters only. */
static void control(const char *cmd, char *reply, size_t size)
{
	struct sockaddr_un local = { .sun_family = AF_UNIX,
				     .sun_path = "/run/test-status" };
	struct sockaddr_un server = { .sun_family = AF_UNIX,
				      .sun_path = "/run/wpa/wlan1" };
	int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	struct pollfd event = { .fd = fd, .events = POLLIN };
	ssize_t count;

	CHECK(fd >= 0 && !bind(fd, (struct sockaddr *)&local, sizeof(local)));
	CHECK(!connect(fd, (struct sockaddr *)&server, sizeof(server)));
	CHECK(send(fd, cmd, strlen(cmd), 0) == (ssize_t)strlen(cmd));
	CHECK(poll(&event, 1, 2500) == 1);
	count = recv(fd, reply, size - 1, 0);
	CHECK(count > 0);
	reply[count] = 0;
	close(fd);
	CHECK(!unlink(local.sun_path));
}

static void verify_security(int sae)
{
	char reply[4096];

	control("STATUS", reply, sizeof(reply));
	CHECK(strstr(reply, "\nwpa_state=COMPLETED\n"));
	CHECK(strstr(reply,
		     sae ? "\nkey_mgmt=SAE-EXT-KEY\n" : "\nkey_mgmt=OWE\n"));
	CHECK(strstr(reply, "\npairwise_cipher=CCMP\n"));
}

static void associate(int links)
{
	int i, fd = open("/mac80211_hwsim.ko", O_RDONLY);
	CHECK(fd >= 0 &&
	      !syscall(SYS_finit_module, fd, "radios=2 mlo=1 channels=3", 0));
	close(fd);

	/* OpenWrt disables mac80211's default VIF creation. */
	for (i = 0; i < 2; i++) {
		CHECK(!RUN("/add", 1, "/usr/sbin/iw", "phy",
			   i ? "phy1" : "phy0", "interface", "add",
			   i ? "wlan1" : "wlan0", "type", "managed"));
	}
	RUN("/ubus", 0, "/sbin/ubusd");
	for (i = 0; i < 100 && access("/var/run/ubus/ubus.sock", F_OK); i++)
		poll(NULL, 0, 20);
	CHECK(i < 100);
	RUN("/ap", 0, "/usr/sbin/hostapd", "/link0.conf", "/link1.conf",
	    "/link2.conf");
	for (i = 0; i < 240; i++) {
		if (events("/ap", "AP-ENABLED") + events("/ap", "AP-NO_IR") >=
		    LINKS)
			break;
		poll(NULL, 0, 50);
	}
	int ready = events("/ap", "AP-ENABLED");
	int blocked = events("/ap", "AP-NO_IR");
	record("ap_enabled=%d\nno_ir=%d\n", ready, blocked);
	CHECK(ready == links && blocked == LINKS - links);
	RUN("/client", 0, "/usr/sbin/wpa_supplicant", "-Dnl80211", "-iwlan1",
	    "-c/supp.conf");
	for (i = 0; i < 400; i++) {
		if (events("/client", "CTRL-EVENT-CONNECTED") &&
		    events("/ap", "AP-STA-CONNECTED") >= links)
			break;
		poll(NULL, 0, 50);
	}
	CHECK(i < 400);
}

static unsigned mask(const char *name)
{
	char path[192];
	unsigned value;

	snprintf(path, sizeof(path),
		 "/sys/kernel/debug/ieee80211/phy1/netdev:wlan1/%s", name);
	FILE *f = fopen(path, "r");
	CHECK(f && fscanf(f, "%x", &value) == 1);
	fclose(f);
	return value;
}

/* One ordinary, locally requested client reconnect. Only the two
 * simulated radios live in this VM. Wait for both ends to settle. */
static void rejoin(int links, int sae)
{
	unsigned expected = (1U << links) - 1;
	char reply[64];
	int i;

	CHECK(!events("/client", "CTRL-EVENT-DISCONNECTED"));
	CHECK(mask("valid_links") == expected &&
	      mask("active_links") == expected);
	verify_security(sae);
	control("DISCONNECT", reply, sizeof(reply));
	CHECK(!strcmp(reply, "OK\n"));
	for (i = 0; i < 200; i++) {
		if (events("/client", "CTRL-EVENT-DISCONNECTED") == 1 &&
		    events("/ap", "AP-STA-DISCONNECTED") >= links)
			break;
		poll(NULL, 0, 50);
	}
	CHECK(i < 200);

	control("RECONNECT", reply, sizeof(reply));
	CHECK(!strcmp(reply, "OK\n"));
	for (i = 0; i < 400; i++) {
		if (events("/client", "CTRL-EVENT-CONNECTED") == 2 &&
		    events("/ap", "AP-STA-CONNECTED") >= 2 * links)
			break;
		poll(NULL, 0, 50);
	}
	CHECK(i < 400);
	verify_security(sae);
	CHECK(mask("valid_links") == expected &&
	      mask("active_links") == expected);
}

static void endpoint(struct endpoint *ep)
{
	struct ifreq rq = {};

	ep->fd = socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC, htons(PROTOCOL));
	CHECK(ep->fd >= 0);
	ep->ll.sll_family = AF_PACKET;
	ep->ll.sll_protocol = htons(PROTOCOL);
	ep->ll.sll_halen = 6;
	ep->ll.sll_ifindex = if_nametoindex(ep->name);
	CHECK(ep->ll.sll_ifindex &&
	      !bind(ep->fd, (struct sockaddr *)&ep->ll, sizeof(ep->ll)));
	CHECK(strlen(ep->name) < sizeof(rq.ifr_name));
	strcpy(rq.ifr_name, ep->name);
	CHECK(!ioctl(ep->fd, SIOCGIFHWADDR, &rq));
	memcpy(ep->mac, rq.ifr_hwaddr.sa_data, 6);
}

/* Use the same read-only nl80211 tool a board operator can run. This
 * simulator supplies TX packets and bytes. Other drivers may omit fields. */
static void read_stats(int links, struct stats *values, int interval)
{
	const unsigned freq[] = { 2412, 5180, 5975 };
	unsigned long long elapsed = 0;
	char line[512];
	unsigned seen = 0;
	FILE *f = fopen(interval ? "/window" : "/stats", "r");
	CHECK(f);
	while (fgets(line, sizeof(line), f)) {
		unsigned id, mhz, peers;
		struct stats s;
		char kind[16];
		CHECK(sscanf(line,
			     "%15s id=%u mhz=%u peers=%u tx_bytes64=%llu "
			     "rx_bytes64=%*s tx_packets=%llu",
			     kind, &id, &mhz, &peers, &s.bytes, &s.packets) == 6);
		CHECK(!strcmp(kind, interval ? "mlo_delta" : "mlo_link"));
		if (interval) {
			unsigned long long time;
			char *p = strstr(line, " elapsed_us=");
			CHECK(p && sscanf(p, " elapsed_us=%llu", &time) == 1);
			CHECK(time >= 100000 && (!elapsed || elapsed == time));
			elapsed = time;
		}
		CHECK(id < LINKS && !(seen & (1U << id)) && mhz == freq[id] &&
		      peers == 1);
		values[id] = s;
		seen |= 1U << id;
	}
	CHECK(feof(f) && seen == (1U << links) - 1);
	fclose(f);
	if (interval)
		record("window_us=%llu\n", elapsed);
}

static void sample(struct endpoint *ep, int links, struct stats *values)
{
	CHECK(!RUN("/stats", 1, "/usr/bin/ucode", "/tx8_mlo_stats.uc",
		   ep->name));
	read_stats(links, values, 0);
}

static void check_window(pid_t sampler, int links)
{
	struct stats values[LINKS] = {};
	int status;

	CHECK(waitpid(sampler, &status, 0) == sampler && WIFEXITED(status) &&
	      !WEXITSTATUS(status));
	read_stats(links, values, 1);
	for (int i = 0; i < links; i++) {
		CHECK(values[i].packets && values[i].bytes);
		record("window_link%d_packets=%llu\n", i, values[i].packets);
		record("window_link%d_bytes=%llu\n", i, values[i].bytes);
	}
}

static unsigned payload(unsigned char *buf, unsigned index)
{
	static const unsigned lengths[] = { 144, 218, 1190, 1342 };
	unsigned len = lengths[(index / 2) % 4];

	memset(buf, index + 5, len);
	memcpy(buf, "W1700K-GUEST", 12);
	memcpy(buf + 12, &index, sizeof(index));
	return len;
}

static void submit(const struct endpoint *src, const struct endpoint *dst,
		   unsigned index)
{
	static const int tids[] = { 0, 6, 4, 1 };
	unsigned char buf[1400];
	unsigned len = payload(buf, index);
	/* Linux maps priorities in this range to explicit 802.1D values. */
	int priority = 256 + tids[(index / 2) % 4];
	struct sockaddr_ll to = src->ll;

	CHECK(!setsockopt(src->fd, SOL_SOCKET, SO_PRIORITY, &priority,
			  sizeof(priority)));
	memcpy(to.sll_addr, dst->mac, 6);
	CHECK(sendto(src->fd, buf, len, 0, (struct sockaddr *)&to,
		     sizeof(to)) == len);
}

static void receive(const struct endpoint *dst, const struct endpoint *src,
		    unsigned first)
{
	struct pollfd event = { .fd = dst->fd, .events = POLLIN };
	unsigned seen = 0;

	/* ACs and links may reorder. Require the right interface, sender,
	 * direction, complete payload and exactly one copy of each frame. */
	for (unsigned i = 0; i < BATCH; i++) {
		unsigned char frame[2048], want[1400];
		struct sockaddr_ll from;
		socklen_t size = sizeof(from);
		unsigned index, bit;
		ssize_t len;

		CHECK(poll(&event, 1, 2500) == 1);
		len = recvfrom(dst->fd, frame, sizeof(frame), 0,
			       (struct sockaddr *)&from, &size);
		CHECK(len >= 16 && from.sll_ifindex == dst->ll.sll_ifindex &&
		      !memcmp(from.sll_addr, src->mac, 6));
		memcpy(&index, frame + 12, sizeof(index));
		CHECK(index >= first && index < first + 2 * BATCH &&
		      !((index - first) & 1));
		bit = 1U << ((index - first) / 2);
		CHECK(!(seen & bit) && len == payload(want, index) &&
		      !memcmp(want, frame, len));
		seen |= bit;
	}
	CHECK(seen == (1U << BATCH) - 1);
}

static void check_deltas(struct endpoint *ep, const char *role, int links,
			 unsigned minimum)
{
	struct stats after[LINKS] = {};
	unsigned long long total = 0;
	sample(ep, links, after);
	for (int i = 0; i < links; i++) {
		CHECK(after[i].packets > ep->before[i].packets &&
		      after[i].bytes > ep->before[i].bytes);
		unsigned long long delta =
			after[i].packets - ep->before[i].packets;
		total += delta;
		record("%s_link%d_packets=%llu\n", role, i, delta);
		record("%s_link%d_bytes=%llu\n", role, i,
		       after[i].bytes - ep->before[i].bytes);
	}
	CHECK(total >= minimum);
}

/* Send Ethernet frames from the associated station through the AP.
 * A bound packet socket receives the replies without creating another
 * local IP address that would bypass the forwarding path.
 */
static void forward_wifi(struct endpoint *ap, struct endpoint *sta, int links,
			 int sae)
{
	int wired, wan, one = 1;
	struct sockaddr_ll addr = sta->ll;
	int fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ALL));

	addr.sll_protocol = htons(ETH_P_ALL);
	CHECK(fd >= 0 && !setsockopt(fd, SOL_PACKET, PACKET_IGNORE_OUTGOING,
				     &one, sizeof(one)));
	CHECK(!bind(fd, (struct sockaddr *)&addr, sizeof(addr)));
	/* Both radios share a network namespace. Consume station replies
	 * after AF_PACKET, before the router can forward them a second time.
	 */
	CHECK(!rules("/station.nft"));
	station_mac = sta->mac;
	prepare_ports(&wired, NULL, &wan);
	sample(ap, links, ap->before);
	sample(sta, links, sta->before);
	forward_matrix(fd, wired, wan);
	cleanup_peer();
	observe("radio_peer_remaining", 9200, 0, 0);

	/* Install the generated routed-only retry on an existing ruleset.
	 * Both kinds of packet must still arrive. Only the new routed
	 * tuple should enter the software flowtable.
	 */
	CHECK(!rules("/route_only_retry.nft"));
	exchange(fd, wired, (struct flow){ .port = 9600 }, 0, 32);
	exchange(fd, wan, (struct flow){ .routed = 1, .nat = 1, .port = 9700 }, 0, 32);
	observe("retry_bridged", 9600, 0, 0);
	observe("retry_routed", 9700, 1, 1);
	unsigned received = packet_counter("/station-counter.nft");
	CHECK(received == packet_count / 2);
	record("station_replies=%u\n", received);
	record("packets=%u\n", packet_count);
	check_deltas(ap, "forward_ap", links, packet_count / 2);
	check_deltas(sta, "forward_client", links, packet_count / 2);

	/* New samples and new tuples. Never subtract counters across a
	 * disconnect or assume the first association remained cached. */
	rejoin(links, sae);
	sample(ap, links, ap->before);
	sample(sta, links, sta->before);
	exchange(fd, wired, (struct flow){ .port = 9800 }, 0, 32);
	exchange(fd, wan, (struct flow){ .routed = 1, .nat = 1, .port = 9900 }, 0, 32);
	observe("rejoin_bridged", 9800, 0, 0);
	observe("rejoin_routed", 9900, 1, 1);
	CHECK(packet_counter("/station-counter.nft") == received + 32);
	check_deltas(ap, "rejoin_ap", links, 32);
	check_deltas(sta, "rejoin_client", links, 32);
	record("rejoin_packets=%u\n", packet_count - 2 * received);
	close(fd);
}

static void network(void)
{
	struct endpoint ap = { .name = "wlan0" }, sta = { .name = "wlan1" };
	FILE *f = fopen("/links", "r");
	int links;

	CHECK(f && fscanf(f, "%d", &links) == 1 && (links == 2 || links == 3));
	fclose(f);
	CHECK(!mount("debugfs", "/sys/kernel/debug", "debugfs", 0, NULL));
	int sae = access("/sae", F_OK) == 0;
	if (sae)
		sae_config();
	associate(links);
	verify_security(sae);
	record("sae_ext_key=%d\n", sae);
	unsigned expected = (1U << links) - 1;
	CHECK(mask("valid_links") == expected &&
	      mask("active_links") == expected);
	endpoint(&ap);
	endpoint(&sta);
	sample(&ap, links, ap.before);
	sample(&sta, links, sta.before);
	/* Nest the on-device sampler inside the two AP reads. Pace the
	 * batches using the guest clock so the interval spans traffic. */
	pid_t sampler = RUN("/window", 0, "/usr/bin/ucode", "/tx8_mlo_stats.uc",
			    ap.name, "100");
	for (unsigned first = 0; first < 2 * FRAMES; first += 2 * BATCH) {
		poll(NULL, 0, 10);
		for (unsigned j = first; j < first + 2 * BATCH; j += 2) {
			submit(&ap, &sta, j);
			submit(&sta, &ap, j + 1);
		}
		receive(&sta, &ap, first);
		receive(&ap, &sta, first + 1);
	}
	check_window(sampler, links);
	record("batch_each_way=%u\n", BATCH);
	check_deltas(&ap, "ap", links, FRAMES);
	check_deltas(&sta, "client", links, FRAMES);
	forward_wifi(&ap, &sta, links, sae);
	verify_security(sae);
	CHECK(mask("valid_links") == expected &&
	      mask("active_links") == expected);
	CHECK(events("/client", "CTRL-EVENT-DISCONNECTED") == 1);
	record("active_mask=%u\nframes_each_way=%d\n", expected, FRAMES);
}
