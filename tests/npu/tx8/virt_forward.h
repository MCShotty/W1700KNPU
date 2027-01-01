// SPDX-License-Identifier: GPL-2.0-only
/* Shared packet and policy checks for disconnected QEMU guests only. */
#ifndef TX8_VIRT_FORWARD_H
#define TX8_VIRT_FORWARD_H
#include "virt_init.h"
#include <linux/if_pppox.h>
#include <linux/if_tun.h>
#include <linux/if_vlan.h>
#include <linux/ppp-ioctl.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h>

static int ctl;

/* A raw station endpoint needs its own MLD address on Ethernet frames.
 * TAP-only tests use the fixed test addresses for both endpoints. */
static const unsigned char *station_mac;
static unsigned packet_count, wan_vid, session;

/* Invoke the same netfilter API that the driver calls on a key or
 * station transition. This test does not inject an actual device event. */
static void cleanup_peer(void)
{
	int fd = open("/virt_peer.ko", O_RDONLY);

	CHECK(fd >= 0 && !syscall(SYS_finit_module, fd, "", 0));
	close(fd);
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
	memcpy(address, id == 10 && station_mac ? station_mac : bytes, 6);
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
	/* A PPP peer is point-to-point and has no link-layer address. */
	if (id)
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
	if (!id)
		return;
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
	int routed, v6, tcp, nat, probe;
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

	/* A normal PPPoE exchange stays within the path MTU. The
	 * separate probe sets DF on IPv4 and expects an ICMP reply. */
	if (session && f->routed && (step >= 32 || step % 4 == 3))
		len = (f->probe ? 1500 : 1492) - (f->v6 ? 40 : 20);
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
		if (f->probe)
			word(ip + 6, 0x4000); /* Don't fragment */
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

/* The eight bytes of PPPoE and PPP must fit in the Ethernet payload. */
static unsigned pppoe(unsigned char *frame, unsigned size, int v6)
{
	CHECK(size >= 14 && size <= 14 + 1492);
	memmove(frame + 22, frame + 14, size - 14);
	word(frame + 12, ETH_P_PPP_SES);
	word(frame + 14, 0x1100);
	word(frame + 16, session);
	word(frame + 18, size - 14 + 2);
	word(frame + 20, v6 ? PPP_IPV6 : PPP_IP);
	return size + 8;
}

/* Confirm a 1500-byte datagram gets an actionable ICMP error on the
 * original LAN tuple, including after IPv4 source NAT. Check the quote
 * rather than accepting an unrelated ICMP packet on this socket.
 */
static void path_mtu(int lan, struct flow flow)
{
	unsigned char sent[1514], actual[2048], *ip = actual + 14;
	unsigned hdr = flow.v6 ? 40 : 20;
	unsigned addr = flow.v6 ? 8 : 12, width = flow.v6 ? 16 : 4;
	unsigned char *icmp = ip + hdr, *quote = icmp + 8;
	struct pollfd event = { .fd = lan, .events = POLLIN };

	flow.probe = 1;
	CHECK(frame(sent, &flow, 32, 0) == sizeof(sent));
	CHECK(write(lan, sent, sizeof(sent)) == sizeof(sent));
	for (int i = 0; i < 64; i++) {
		ssize_t size;
		unsigned len, sum;

		CHECK(poll(&event, 1, 2000) == 1);
		size = read(lan, actual, sizeof(actual));
		CHECK(size > 0);
		if (size < 14 + 2 * hdr + 16 || memcmp(actual, sent + 6, 6) ||
		    memcmp(actual + 12, sent + 12, 2) ||
		    ip[flow.v6 ? 6 : 9] != (flow.v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP))
			continue;
		len = size - 14 - hdr;
		sum = add_words(icmp, len);
		if (flow.v6) {
			CHECK(icmp[0] == 2 && !icmp[1] && !icmp[4] && !icmp[5]);
			sum += add_words(ip + 8, 32) + IPPROTO_ICMPV6 + len;
		} else {
			CHECK(ip[0] == 0x45 && !checksum(add_words(ip, 20)));
			CHECK(icmp[0] == 3 && icmp[1] == 4);
		}
		CHECK(!checksum(sum) && (icmp[6] << 8 | icmp[7]) == 1492);
		CHECK(!memcmp(ip + addr + width, sent + 14 + addr, width));
		CHECK(!memcmp(quote + addr, sent + 14 + addr, 2 * width));
		CHECK(!memcmp(quote + hdr, sent + 14 + hdr, 8));
		return;
	}
	finish(__LINE__);
}

/* Insert the 802.1Q header at the TAP boundary. The comparison covers
 * all four bytes, including the VID, on every returned WAN frame. */
static unsigned tag(unsigned char *frame, unsigned size, unsigned vid)
{
	if (!vid)
		return size;
	CHECK(size >= 14 && size <= 1514 && vid < 4095);
	memmove(frame + 16, frame + 12, size - 12);
	word(frame + 12, 0x8100);
	word(frame + 14, vid);
	return size + 4;
}

static int transfer_tag(int in, int out, struct flow *f, unsigned step,
			unsigned reply_vid)
{
	unsigned char sent[1518], want[1518], actual[2048];
	unsigned size = frame(sent, f, step, 0);
	struct pollfd event = { .fd = out, .events = POLLIN };
	unsigned layer4 = f->v6 ? 54 : 34;

	CHECK(size == frame(want, f, step, 1));
	/* Encapsulate only the WAN wire. TCP sequences count the inner
	 * payload and exclude both PPPoE and VLAN headers. */
	int reply = step & 1;
	unsigned out_vid = f->routed && !reply ? wan_vid : 0;
	unsigned shift = out_vid ? 4 : 0;
	unsigned expected = size, send_size = size;
	int reject = f->port == 59999 || reply_vid != wan_vid;
	int ppp_out = session && f->routed && !reply;

	if (session && f->routed) {
		if (reply)
			send_size = pppoe(sent, size, f->v6);
		else
			expected = pppoe(want, size, f->v6);
	}
	expected = tag(want, expected, out_vid);
	send_size = tag(sent, send_size, f->routed && reply ? reply_vid : 0);

	CHECK(write(in, sent, send_size) == send_size);
	for (int i = 0; i < 64; i++) {
		int ready = poll(&event, 1, reject ? 150 : 2000);
		ssize_t count;

		CHECK(ready >= 0);
		if (!ready)
			return 0;
		count = read(out, actual, sizeof(actual));
		CHECK(count > 0);
		/* Ignore unsolicited IGMP, ARP and neighbor discovery. */
		if ((actual[0] & 1) || count < 54)
			continue;
		/* PPP carries multicast reports to a unicast Ethernet peer.
		 * Only set aside actual IP multicast on that path. */
		if (ppp_out && count >= 62 + shift &&
		    actual[12 + shift] == 0x88 && actual[13 + shift] == 0x64) {
			const unsigned char *ip = actual + 22 + shift;
			if ((ip[0] >> 4 == 6 && ip[24] == 0xff) ||
			    (ip[0] >> 4 == 4 && ip[16] >> 4 == 0xe))
				continue;
		}
		if (reject && !memcmp(actual, want, 6))
			return 1;
		if (count < 54 + shift ||
		    memcmp(actual + 12 + shift, want + 12 + shift, 2) ||
		    (f->v6 && !ppp_out && actual[20 + shift] != want[20 + shift]))
			continue;
		if (count != expected && !(expected < 60 && count == 60)) {
			record("size %zd want %u step %u port %u\n",
			       count, expected, step, f->port);
			finish(__LINE__);
		}
		for (unsigned j = 0; j < expected; j++) {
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

static int transfer(int in, int out, struct flow *f, unsigned step)
{
	return transfer_tag(in, out, f, step, wan_vid);
}

/* In this guest the flag request reaches nft and conntrack. No device
 * can accept a hardware bind. Inspect each tuple, including both NAT flows. */
enum { ABSENT, TRACKED, OFFLOADED };

static void read_flows(unsigned base, unsigned count, uint8_t *state)
{
	char line[1024];
	FILE *ct = fopen("/proc/net/nf_conntrack", "r");

	CHECK(ct);
	memset(state, ABSENT, count);
	while (fgets(line, sizeof(line), ct)) {
		char *port = strstr(line, "dport=");
		unsigned id;

		if (!port || sscanf(port, "dport=%u", &id) != 1 ||
		    id < base || id >= base + count)
			continue;
		CHECK(!state[id - base] && !strstr(line, "[HW_OFFLOAD]"));
		state[id - base] = strstr(line, "[OFFLOAD]") ? OFFLOADED : TRACKED;
	}
	CHECK(feof(ct));
	fclose(ct);
}

static void observe(const char *name, unsigned base, unsigned wanted,
		    int enabled)
{
	uint8_t state[12];
	unsigned seen = 0, offloaded = 0;

	read_flows(base, sizeof(state), state);
	for (unsigned i = 0; i < sizeof(state); i++) {
		if (state[i] != ABSENT)
			seen |= 1U << i;
		if (state[i] == OFFLOADED)
			offloaded |= 1U << i;
	}
	if ((wanted && seen != wanted) || offloaded != (enabled ? wanted : 0)) {
		record("tuples %s seen=%x sw=%x\n", name, seen, offloaded);
		finish(__LINE__);
	}
	record("%s=%d\n", name, __builtin_popcount(offloaded));
}

/* Read a single response to an nft list command. */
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

static unsigned packet_counter(const char *path)
{
	char text[512], *start;
	unsigned packets;

	nft_output(path, text, sizeof(text));
	start = strstr(text, "packets ");
	CHECK(start && sscanf(start, "packets %u", &packets) == 1);
	return packets;
}

static void counters(int enabled)
{
	const char *files[] = { "/route-counter.nft", "/bridge-counter.nft" };
	const char *names[] = { "routed", "bridged" };
	const unsigned full[] = { 6 * 32, 4 * 32 };

	for (int i = 0; i < 2; i++) {
		unsigned packets = packet_counter(files[i]);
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
		CHECK(!!strstr(text, "\"pppoe-wan\"") == (i == 0 && session));
		CHECK(!!strstr(text, "\"mld0\"") == (stage == 1));
		CHECK(!!strstr(text, "\"mld0.sta*\"") == (stage == 1));
		CHECK(!!strstr(text, "\"mld1\"") == (stage == 2));
		CHECK(!!strstr(text, "\"mld1.sta*\"") == (stage == 2));
	}
}

static const char *setup_uplink(void)
{
	struct vlan_ioctl_args req = { .cmd = SET_VLAN_NAME_TYPE_CMD };
	FILE *f = fopen("/wan-vlan", "r");

	if (!f) {
		CHECK(errno == ENOENT);
		return "eth1";
	}
	CHECK(fscanf(f, "%u", &wan_vid) == 1 && wan_vid == 201);
	fclose(f);
	req.u.name_type = VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD;
	CHECK(!ioctl(ctl, SIOCSIFVLAN, &req));
	req.cmd = ADD_VLAN_CMD;
	strcpy(req.device1, "eth1");
	req.u.VID = wan_vid;
	CHECK(!ioctl(ctl, SIOCSIFVLAN, &req));
	bring_up("eth1.201", 2);
	record("wan_vlan=%u\n", wan_vid);
	return "eth1.201";
}

/* Hand a local session directly to the guest kernel. This exercises the
 * data plane only. No access concentrator, discovery or login is involved.
 * PID 1 retains the unit, channel and socket until the guest powers off.
 */
static const char *setup_pppoe(const char *lower)
{
	struct sockaddr_pppox peer = {
		.sa_family = AF_PPPOX,
		.sa_protocol = PX_PROTO_OE,
	};
	struct npioctl mode = { .protocol = PPP_IP, .mode = NPMODE_PASS };
	struct ifreq req;
	int unit = 0, channel, fd, link, sock;
	FILE *f = fopen("/wan-pppoe", "r");

	if (!f) {
		CHECK(errno == ENOENT);
		return lower;
	}
	CHECK(fscanf(f, "%u", &session) == 1 && session == 42);
	fclose(f);
	peer.sa_addr.pppoe.sid = htons(session);
	mac(peer.sa_addr.pppoe.remote, 20);
	CHECK(strlen(lower) < sizeof(peer.sa_addr.pppoe.dev));
	strcpy(peer.sa_addr.pppoe.dev, lower);
	sock = socket(AF_PPPOX, SOCK_STREAM | SOCK_CLOEXEC, PX_PROTO_OE);
	CHECK(sock >= 0 && !connect(sock, (void *)&peer, sizeof(peer)));
	CHECK(!ioctl(sock, PPPIOCGCHAN, &channel));
	fd = open("/dev/ppp", O_RDWR | O_CLOEXEC);
	link = open("/dev/ppp", O_RDWR | O_CLOEXEC);
	CHECK(fd >= 0 && link >= 0);
	CHECK(!ioctl(fd, PPPIOCNEWUNIT, &unit) && unit == 0);
	CHECK(!ioctl(link, PPPIOCATTCHAN, &channel));
	CHECK(!ioctl(link, PPPIOCCONNECT, &unit));
	CHECK(!ioctl(fd, PPPIOCSNPMODE, &mode));
	mode.protocol = PPP_IPV6;
	CHECK(!ioctl(fd, PPPIOCSNPMODE, &mode));

	device(&req, "ppp0");
	strcpy(req.ifr_newname, "pppoe-wan");
	CHECK(!ioctl(ctl, SIOCSIFNAME, &req));
	device(&req, "pppoe-wan");
	req.ifr_mtu = 1492;
	CHECK(!ioctl(ctl, SIOCSIFMTU, &req));
	CHECK(!ioctl(ctl, SIOCGIFMTU, &req) && req.ifr_mtu == 1492);
	record("wan_mtu=%d\n", req.ifr_mtu);
	CHECK(!ioctl(ctl, SIOCGIFFLAGS, &req));
	req.ifr_flags |= IFF_UP;
	CHECK(!ioctl(ctl, SIOCSIFFLAGS, &req));
	record("wan_pppoe=%u\n", session);
	return "pppoe-wan";
}

/* Pass NULL if hostapd already owns wlan0. The station and the
 * wired peer use different ports of this bridge in the radio test. */
static void prepare_ports(int *ethernet, int *virtual_ap, int *wan)
{
	ctl = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	CHECK(ctl >= 0);
	*ethernet = tap("eth0");
	if (virtual_ap)
		*virtual_ap = tap("wlan0");
	*wan = tap("eth1");
	CHECK(!ioctl(ctl, SIOCBRADDBR, "br-lan"));
	bring_up("eth0", 3);
	if (virtual_ap)
		bring_up("wlan0", 4);
	bring_up("eth1", 2);
	const char *uplink = setup_pppoe(setup_uplink());
	port("eth0");
	port("wlan0");
	bring_up("br-lan", 1);
	address("br-lan", "192.0.2.1", "192.0.2.2", 10);
	address(uplink, "198.51.100.1", "198.51.100.2", session ? 0 : 20);
	write_knob("/proc/sys/net/ipv4/ip_forward", "1");
	write_knob("/proc/sys/net/ipv6/conf/all/forwarding", "1");
	address6("br-lan", "2001:db8:1::1", "2001:db8:1::2", 10);
	address6(uplink, "2001:db8:2::1", "2001:db8:2::2", session ? 0 : 20);
}

static void forward_matrix(int client, int peer, int wan)
{
	for (int on = 0; on <= 1; on++) {
		struct flow deny = { .routed = 1, .port = 59999 };
		unsigned base = on ? 9000 : 9100;

		CHECK(!rules(on ? "/policy.nft" : "/control.nft"));
		CHECK(!transfer(client, wan, &deny, 0));
		matrix(client, peer, wan, base, 0);
		observe(on ? "enabled" : "disabled", base, 0xcff, on);
		counters(on);
		if (session) {
			for (int v6 = 0; v6 <= 1; v6++) {
				struct flow f = { .routed = 1, .v6 = v6, .nat = !v6,
						  .port = base + (v6 ? 6 : 10) };
				path_mtu(client, f);
				exchange(client, wan, f, 32, 2);
			}
			observe(on ? "mtu_enabled" : "mtu_disabled", base, 0xcff, on);
			record("mtu_%s_replies=2\n", on ? "flowtable" : "control");
		}
	}
	record("refused=2\n");
	if (wan_vid) {
		/* Keep the tuples fixed. Neither a missing tag nor the wrong
		 * VID may take a warm accelerated route. Recheck the valid
		 * path immediately after each pair of negative controls. */
		const unsigned ports[] = { 9004, 9006, 9010 };

		for (unsigned i = 0; i < 3; i++) {
			struct flow f = { .routed = 1, .v6 = i == 1, .nat = i == 2,
					  .port = ports[i] };
			CHECK(!transfer_tag(wan, client, &f, 33, 0));
			CHECK(!transfer_tag(wan, client, &f, 33, wan_vid + 1));
			exchange(client, wan, f, 32, 2);
		}
		record("rejected_tags=6\n");
		observe("after_tag_checks", 9000, 0xcff, 1);
	}

	/* From here the nft transactions come from the selected fw4 ucode. */
	CHECK(!rules("/start.nft"));
	inspect_hooks(0);
	matrix(client, peer, wan, 9200, 1);
	observe("fw4", 9200, 0xff, 1);
}

#endif
