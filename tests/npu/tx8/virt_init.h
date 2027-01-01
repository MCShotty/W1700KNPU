// SPDX-License-Identifier: GPL-2.0-only
/* PID 1 helpers for the disconnected ARM64 QEMU tests. */
#ifndef TX8_VIRT_INIT_H
#define TX8_VIRT_INIT_H
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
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

static void network(void);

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

#endif
