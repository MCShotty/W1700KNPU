// SPDX-License-Identifier: GPL-2.0-only
/* Initramfs PID 1 for the isolated QEMU virt smoke test only.
 * The TAPs have no host backend. All addresses are documentation ranges.
 * The host reads this guest's one-page report after power-off. No serial
 * driver, disk, physical device, network socket to the host or SSH is needed.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <linux/sockios.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <poll.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

/* One page in the guest's private RAM backing file, still present when
 * QEMU exits. The selected kernel lacks a PL011 console on this platform.
 */
static char report[4096] __attribute__((aligned(4096)));
static size_t used;
static int ctl;
static unsigned packet_count;

static void record(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	if (used < sizeof(report))
		used += vsnprintf(report + used, sizeof(report) - used, fmt,
				  ap);
	va_end(ap);
}

static void finish(int line) __attribute__((noreturn));
static void finish(int line)
{
	if (line)
		record("FAIL line=%d errno=%d\n", line, errno);
	else
		record("PASS\n");
	/* QEMU keeps the shared page in the private memory backend. */
	asm volatile("" : : "m"(report) : "memory");
	reboot(RB_POWER_OFF);
	for (;;)
		pause();
}

#define CHECK(cond)                       \
	do {                              \
		if (!(cond))              \
			finish(__LINE__); \
	} while (0)

static void modules(void)
{
	FILE *f = fopen("/modules", "r");
	char path[192];
	int count = 0;

	CHECK(f);
	while (fgets(path, sizeof(path), f)) {
		int fd, ret;

		path[strcspn(path, "\n")] = 0;
		fd = open(path, O_RDONLY);
		CHECK(fd >= 0);
		ret = syscall(SYS_finit_module, fd, "", 0);
		if (ret)
			record("module %s errno=%d\n", path, errno);
		CHECK(!ret);
		close(fd);
		count++;
	}
	CHECK(feof(f));
	fclose(f);
	record("modules=%d\n", count);
}

static int rules(const char *path)
{
	int status;
	pid_t pid = fork();

	CHECK(pid >= 0);
	if (!pid) {
		int fd = open("/nft.out", O_WRONLY | O_CREAT | O_TRUNC, 0600);

		if (fd < 0 || dup2(fd, 1) < 0 || dup2(fd, 2) < 0)
			_exit(125);
		execl("/usr/sbin/nft", "nft", "-f", path, (char *)NULL);
		_exit(126);
	}
	CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
	if (WEXITSTATUS(status)) {
		char msg[512] = {};
		int fd = open("/nft.out", O_RDONLY);

		CHECK(fd >= 0);
		CHECK(read(fd, msg, sizeof(msg) - 1) >= 0);
		close(fd);
		record("nft %s status=%d %s\n", path, WEXITSTATUS(status), msg);
		return -1;
	}
	return 0;
}

static void device(struct ifreq *req, const char *name)
{
	memset(req, 0, sizeof(*req));
	CHECK(strlen(name) < IFNAMSIZ);
	strcpy(req->ifr_name, name);
}

static int tap(const char *name)
{
	struct ifreq req;
	int fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);

	CHECK(fd >= 0);
	device(&req, name);
	req.ifr_flags = IFF_TAP | IFF_NO_PI;
	CHECK(!ioctl(fd, TUNSETIFF, &req));
	return fd;
}

static void mac(void *address, int id)
{
	unsigned char bytes[6] = { 2, 0, 0, 0, 0, id };
	memcpy(address, bytes, 6);
}

static void bring_up(const char *name, int id)
{
	struct ifreq req;

	device(&req, name);
	req.ifr_hwaddr.sa_family = ARPHRD_ETHER;
	mac(req.ifr_hwaddr.sa_data, id);
	CHECK(!ioctl(ctl, SIOCSIFHWADDR, &req));
	CHECK(!ioctl(ctl, SIOCGIFFLAGS, &req));
	req.ifr_flags |= IFF_UP;
	CHECK(!ioctl(ctl, SIOCSIFFLAGS, &req));
}

static void port(const char *name)
{
	struct ifreq req;
	device(&req, "br-lan");
	req.ifr_ifindex = if_nametoindex(name);
	CHECK(req.ifr_ifindex && !ioctl(ctl, SIOCBRADDIF, &req));
}

static void ipv4(struct sockaddr *p, const char *address)
{
	struct sockaddr_in *a = (struct sockaddr_in *)p;
	a->sin_family = AF_INET;
	CHECK(inet_pton(AF_INET, address, &a->sin_addr) == 1);
}

static void neighbor(const char *name, const char *peer, int id)
{
	struct arpreq arp = {};
	CHECK(strlen(name) < sizeof(arp.arp_dev));
	ipv4(&arp.arp_pa, peer);
	arp.arp_ha.sa_family = ARPHRD_ETHER;
	mac(arp.arp_ha.sa_data, id);
	arp.arp_flags = ATF_COM | ATF_PERM;
	strcpy(arp.arp_dev, name);
	CHECK(!ioctl(ctl, SIOCSARP, &arp));
}

static void address(const char *name, const char *local, const char *peer,
		    int id)
{
	struct ifreq req;

	device(&req, name);
	ipv4(&req.ifr_addr, local);
	CHECK(!ioctl(ctl, SIOCSIFADDR, &req));
	ipv4(&req.ifr_netmask, "255.255.255.0");
	CHECK(!ioctl(ctl, SIOCSIFNETMASK, &req));
	neighbor(name, peer, id);
}

static void write_knob(const char *path, const char *value)
{
	int fd = open(path, O_WRONLY);
	CHECK(fd >= 0 &&
	      write(fd, value, strlen(value)) == (ssize_t)strlen(value));
	close(fd);
}

struct address_request {
	struct nlmsghdr h;
	union {
		struct ifaddrmsg addr;
		struct ndmsg neigh;
	} v;
	unsigned char tail[64];
};

static void netlink_add(struct address_request *req, int code, const void *data,
			unsigned n)
{
	struct nlmsghdr *msg = &req->h;
	unsigned start = NLMSG_ALIGN(msg->nlmsg_len);
	struct rtattr *attr;

	CHECK(n <= 16 && start + RTA_ALIGN(RTA_LENGTH(n)) <= sizeof(*req));
	attr = (struct rtattr *)((unsigned char *)req + start);

	attr->rta_type = code;
	attr->rta_len = RTA_LENGTH(n);
	memcpy(RTA_DATA(attr), data, n);
	msg->nlmsg_len = NLMSG_ALIGN(msg->nlmsg_len) + RTA_ALIGN(attr->rta_len);
}

static void netlink_send(const struct address_request *req)
{
	union {
		struct nlmsghdr head;
		unsigned char data[1024];
	} reply;
	const struct nlmsghdr *msg = &req->h;
	struct nlmsghdr *ack = &reply.head;
	struct nlmsgerr *error = NLMSG_DATA(ack);
	int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
	struct sockaddr_nl addr = { .nl_family = AF_NETLINK };

	CHECK(fd >= 0);
	CHECK(msg->nlmsg_len <= sizeof(*req));
	CHECK(sendto(fd, req, msg->nlmsg_len, 0, (struct sockaddr *)&addr,
		     sizeof(addr)) == msg->nlmsg_len);
	CHECK(recv(fd, reply.data, sizeof(reply), 0) >=
	      (int)NLMSG_LENGTH(sizeof(*error)));
	CHECK(ack->nlmsg_type == NLMSG_ERROR);
	if (error->error) {
		errno = -error->error;
		finish(__LINE__);
	}
	close(fd);
}

static void address6(const char *name, const char *local, const char *peer,
		     int id)
{
	struct address_request req = {};
	unsigned index = if_nametoindex(name);
	unsigned char lladdr[6], bytes[16];

	CHECK(index && inet_pton(AF_INET6, local, bytes) == 1);
	req.h.nlmsg_len = NLMSG_LENGTH(sizeof(req.v.addr));
	req.h.nlmsg_type = RTM_NEWADDR;
	req.v.addr.ifa_family = AF_INET6;
	req.v.addr.ifa_index = index;
	req.v.addr.ifa_prefixlen = 64;
	req.v.addr.ifa_flags = IFA_F_NODAD;
	netlink_add(&req, IFA_LOCAL, bytes, 16);
	req.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE |
			    NLM_F_REPLACE;
	netlink_send(&req);
	memset(&req, 0, sizeof(req));
	req.h.nlmsg_len = NLMSG_LENGTH(sizeof(req.v.neigh));
	req.h.nlmsg_type = RTM_NEWNEIGH;
	req.v.neigh.ndm_family = AF_INET6;
	req.v.neigh.ndm_ifindex = index;
	req.v.neigh.ndm_state = NUD_PERMANENT;
	mac(lladdr, id);
	CHECK(inet_pton(AF_INET6, peer, bytes) == 1);
	netlink_add(&req, NDA_DST, bytes, 16);
	netlink_add(&req, NDA_LLADDR, lladdr, 6);
	req.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE |
			    NLM_F_REPLACE;
	netlink_send(&req);
}

static void word(void *field, unsigned value)
{
	uint16_t data = htons(value);
	memcpy(field, &data, 2);
}

static void dword(void *field, unsigned value)
{
	uint32_t data = htonl(value);
	memcpy(field, &data, 4);
}

static unsigned add_words(const unsigned char *p, unsigned n)
{
	unsigned sum = 0;
	CHECK(!(n & 1));
	for (unsigned i = 0; i < n; i += 2)
		sum += (p[i] << 8) + p[i + 1];
	return sum;
}

static uint16_t checksum(unsigned sum)
{
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return ~sum;
}

/* Alternating directions. A TCP flow starts with a complete handshake.
 * All packets have a complete transport checksum, even for IPv4 UDP.
 */
struct flow {
	int routed, v6, tcp, nat;
	unsigned port, client, seq[2];
};

static unsigned frame(unsigned char *buf, const struct flow *f, unsigned step,
		      int delivered)
{
	static const unsigned sizes[] = { 144, 218, 1200, 1500 };
	const int reply = step & 1;
	int af = f->v6 ? AF_INET6 : AF_INET;
	const char *a = f->v6 ? "2001:db8:1::2" : "192.0.2.2";
	const char *b =
		f->v6 ? (f->routed ? "2001:db8:2::2" : "2001:db8:1::3") :
			(f->routed ? "198.51.100.2" : "192.0.2.3");
	unsigned proto = f->tcp ? IPPROTO_TCP : IPPROTO_UDP;
	unsigned len = f->tcp && step < 3 ? 20 :
					    sizes[step % 4] - (f->v6 ? 40 : 20);
	unsigned char *ip = buf + 14, *l4 = ip + (f->v6 ? 40 : 20);
	unsigned char *src = ip + (f->v6 ? 8 : 12);
	unsigned width = f->v6 ? 16 : 4;
	unsigned peer = f->routed ? 20 : 11;
	unsigned client = f->client ?: 10;
	unsigned ttl = f->routed && delivered ? 63 : 64;
	unsigned sum;

	if (client != 10) {
		CHECK(!f->v6 && (client == 12 || client == 13));
		a = client == 12 ? "192.0.2.4" : "192.0.2.5";
	}
	memset(buf, 0, 1514);
	mac(buf, reply ? client : peer);
	mac(buf + 6, reply ? peer : client);
	if (f->routed) {
		if (delivered)
			mac(buf + 6, reply ? 1 : 2);
		else
			mac(buf, reply ? 2 : 1);
	}
	if (f->nat && (reply != delivered))
		a = "198.51.100.1";
	CHECK(inet_pton(af, reply ? b : a, src) == 1);
	CHECK(inet_pton(af, reply ? a : b, src + width) == 1);
	if (f->v6) {
		word(buf + 12, 0x86dd);
		word(ip, 0x6b80);
		word(ip + 4, len);
		ip[6] = proto;
		ip[7] = ttl;
	} else {
		word(buf + 12, 0x0800);
		ip[0] = 0x45;
		ip[1] = 46 << 2;
		word(ip + 2, 20 + len);
		word(ip + 4, step);
		ip[8] = ttl;
		ip[9] = proto;
		word(ip + 10, checksum(add_words(ip, 20)));
	}
	word(l4, reply ? f->port : 1234);
	word(l4 + 2, reply ? 1234 : f->port);
	if (f->tcp) {
		dword(l4 + 4, f->seq[reply]);
		dword(l4 + 8, step ? f->seq[!reply] : 0);
		l4[12] = 5 << 4;
		l4[13] = step == 0 ? 2 : step == 1 ? 18 : step == 2 ? 16 : 24;
		word(l4 + 14, 32768);
	} else {
		word(l4 + 4, len);
	}
	if (len > 20)
		memset(l4 + 20, 1 + step, len - 20);
	sum = add_words(src, 2 * width) + proto + len + add_words(l4, len);
	word(l4 + (f->tcp ? 16 : 6), checksum(sum) ?: 0xffff);
	return (unsigned)(l4 - buf) + len;
}

static int transfer(int in, int out, struct flow *f, unsigned step)
{
	unsigned char sent[1514], want[1514], actual[2048];
	unsigned size = frame(sent, f, step, 0);
	struct pollfd event = { .fd = out, .events = POLLIN };
	unsigned layer4 = f->v6 ? 54 : 34;

	CHECK(size == frame(want, f, step, 1));
	CHECK(write(in, sent, size) == size);
	for (int i = 0; i < 64; i++) {
		int ready = poll(&event, 1, f->port == 59999 ? 150 : 2000);
		ssize_t count;

		CHECK(ready >= 0);
		if (!ready)
			return 0;
		count = read(out, actual, sizeof(actual));
		CHECK(count > 0);
		/* Ignore unsolicited IGMP, ARP and neighbor discovery. */
		if ((actual[0] & 1) || count < 54 ||
		    memcmp(actual + 12, want + 12, 2) ||
		    (f->v6 && actual[20] != want[20]))
			continue;
		if (count != size && !(size < 60 && count == 60)) {
			record("size %zd want %u step %u port %u proto %u got %u last_mac %u\n",
			       count, size, step, f->port,
			       want[f->v6 ? 20 : 23], actual[f->v6 ? 20 : 23],
			       actual[5]);
			finish(__LINE__);
		}
		for (unsigned j = 0; j < size; j++) {
			if (actual[j] != want[j]) {
				record("port %u step %u byte %u expected %02x found %02x\n",
				       f->port, step, j, want[j], actual[j]);
				finish(__LINE__);
			}
		}
		if (f->tcp)
			f->seq[step & 1] += (step < 2 ? 1 : size - layer4 - 20);
		return 1;
	}
	finish(__LINE__);
}

/* In this guest the flag request reaches nft and conntrack. No device
 * can accept a hardware bind. Inspect each tuple, including both NAT flows. */
static void observe(const char *name, unsigned base, unsigned wanted,
		    int enabled)
{
	char line[1024];
	FILE *ct = fopen("/proc/net/nf_conntrack", "r");
	unsigned seen = 0, offloaded = 0, hw = 0;

	CHECK(ct);
	while (fgets(line, sizeof(line), ct)) {
		char *port = strstr(line, "dport=");
		unsigned id, bit;

		if (!port || sscanf(port, "dport=%u", &id) != 1 || id < base ||
		    id > base + 11)
			continue;
		bit = 1U << (id - base);
		CHECK(!(seen & bit));
		seen |= bit;
		if (strstr(line, "[OFFLOAD]"))
			offloaded |= bit;
		if (strstr(line, "[HW_OFFLOAD]"))
			hw |= bit;
	}
	CHECK(feof(ct));
	fclose(ct);
	if (hw || (wanted && seen != wanted) ||
	    offloaded != (enabled ? wanted : 0)) {
		record("tuples %s seen=%x sw=%x hw=%x\n", name, seen, offloaded,
		       hw);
		finish(__LINE__);
	}
	record("%s=%d\n", name, __builtin_popcount(offloaded));
}

/* List the two families separately, matching the firmware's fw4 queries. */
static void nft_output(const char *path, char *buf, size_t size)
{
	int fd;
	ssize_t n;

	CHECK(!rules(path));
	fd = open("/nft.out", O_RDONLY);
	CHECK(fd >= 0);
	n = read(fd, buf, size - 1);
	CHECK(n > 0 && (size_t)n < size - 1);
	buf[n] = 0;
	close(fd);
}

static void counters(int enabled)
{
	const char *files[] = { "/route-counter.nft", "/bridge-counter.nft" };
	const char *names[] = { "routed", "bridged" };
	const unsigned full[] = { 6 * 32, 4 * 32 };

	for (int i = 0; i < 2; i++) {
		char text[512], *start;
		unsigned packets;

		nft_output(files[i], text, sizeof(text));
		start = strstr(text, "packets ");
		CHECK(start && sscanf(start, "packets %u", &packets) == 1);
		record("%s_%s=%u\n", enabled ? "flowtable" : "control",
		       names[i], packets);
		CHECK(packets &&
		      (enabled ? packets < full[i] : packets == full[i]));
	}
}

static void exchange(int lan, int other, struct flow flow, unsigned first,
		     unsigned n)
{
	flow.seq[0] = 1000;
	flow.seq[1] = 2000;
	for (unsigned i = first; i < first + n; i++) {
		if (!transfer(i & 1 ? other : lan, i & 1 ? lan : other, &flow,
			      i)) {
			record("timeout port %u step %u\n", flow.port, i);
			finish(__LINE__);
		}
	}
	packet_count += n;
}

/* The addresses and payload schedule stay the same across arms. Distinct
 * port ranges avoid reusing an earlier conntrack tuple. */
static void matrix(int lan, int ap, int wan, unsigned base, int masquerade)
{
	for (unsigned i = 0; i < 8; i++) {
		struct flow f = {
			.routed = !!(i & 4),
			.v6 = !!(i & 2),
			.tcp = i & 1,
			.nat = masquerade && (i & 4) && !(i & 2),
			.port = base + i,
		};
		exchange(lan, f.routed ? wan : ap, f, 0, 32);
	}
	if (!masquerade) {
		for (unsigned i = 0; i < 2; i++) {
			struct flow f = { .routed = 1,
					  .tcp = i,
					  .nat = 1,
					  .port = base + 10 + i };
			exchange(lan, wan, f, 0, 32);
		}
	}
}

static void inspect_hooks(int stage)
{
	const char *files[] = { "/list-routed.nft", "/list-bridged.nft" };
	for (int i = 0; i < 2; i++) {
		char text[1024];
		nft_output(files[i], text, sizeof(text));
		CHECK(strstr(text, "flags offload") && strstr(text, "counter"));
		CHECK(strstr(text, "\"eth0\"") && strstr(text, "\"wlan0\"") &&
		      strstr(text, "\"wlan0.sta*\""));
		CHECK(!!strstr(text, "\"eth1\"") == (i == 0));
		CHECK(!!strstr(text, "\"mld0\"") == (stage == 1));
		CHECK(!!strstr(text, "\"mld0.sta*\"") == (stage == 1));
		CHECK(!!strstr(text, "\"mld1\"") == (stage == 2));
		CHECK(!!strstr(text, "\"mld1.sta*\"") == (stage == 2));
	}
}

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

static void network(void)
{
	int lan, ap, wan, first, second;

	ctl = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	CHECK(ctl >= 0);
	lan = tap("eth0");
	ap = tap("wlan0");
	wan = tap("eth1");
	CHECK(!ioctl(ctl, SIOCBRADDBR, "br-lan"));
	bring_up("eth0", 3);
	bring_up("wlan0", 4);
	bring_up("eth1", 2);
	port("eth0");
	port("wlan0");
	bring_up("br-lan", 1);
	address("br-lan", "192.0.2.1", "192.0.2.2", 10);
	address("eth1", "198.51.100.1", "198.51.100.2", 20);
	write_knob("/proc/sys/net/ipv4/ip_forward", "1");
	write_knob("/proc/sys/net/ipv6/conf/all/forwarding", "1");
	address6("br-lan", "2001:db8:1::1", "2001:db8:1::2", 10);
	address6("eth1", "2001:db8:2::1", "2001:db8:2::2", 20);

	for (int on = 0; on <= 1; on++) {
		struct flow deny = { .routed = 1, .port = 59999 };
		unsigned base = on ? 9000 : 9100;

		CHECK(!rules(on ? "/policy.nft" : "/control.nft"));
		CHECK(!transfer(lan, wan, &deny, 0));
		matrix(lan, ap, wan, base, 0);
		observe(on ? "enabled" : "disabled", base, 0xcff, on);
		counters(on);
	}
	record("refused=2\n");

	/* From here the nft transactions come from the selected fw4 ucode. */
	CHECK(!rules("/start.nft"));
	inspect_hooks(0);
	matrix(lan, ap, wan, 9200, 1);
	observe("fw4", 9200, 0xff, 1);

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
	record("packets=%u\n", packet_count);
}

int main(void)
{
	struct utsname kernel;
	char model[64] = {};
	int fd;

	if (getpid() != 1 || mount("proc", "/proc", "proc", 0, NULL) ||
	    mount("sysfs", "/sys", "sysfs", 0, NULL))
		return 125;
	fd = open("/proc/device-tree/compatible", O_RDONLY);
	if (fd < 0 || read(fd, model, sizeof(model) - 1) <= 0 ||
	    strcmp(model, "linux,dummy-virt"))
		return 126;
	close(fd);
	CHECK(!uname(&kernel));
	record("W1700K-%s\nkernel=%s\nmachine=%s\n", "VIRT-CHECK",
	       kernel.release, kernel.machine);
	modules();
	network();
	finish(0);
}
