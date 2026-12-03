/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * The DNS stub resolver for Darwin: src/netdb/linux/resolv.c's protocol
 * code with a libsystem_kernel UDP transport in place of Linux's raw
 * socket syscalls. The nameserver address arrives in spicule's sockaddr
 * layout and is rewritten into BSD's (length byte, family byte) here;
 * SO_RCVTIMEO takes Darwin's struct timeval. Failures are reported as a
 * negative spicule errno, the convention resolv.c's is_sys_error() reads.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include "darwin/kern.h"
#include "darwin/abi.h"

#define SPICULE_RESOLV_TRANSPORT 1

static long resolv_udp_open(const struct sockaddr_in *sv)
{
	unsigned char addr[sizeof *sv];
	int fd = __k_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	if (fd < 0) return -1;
	memcpy(addr, sv, sizeof addr);
	addr[0] = (unsigned char)sizeof addr;
	addr[1] = (unsigned char)sv->sin_family;
	if (__k_connect(fd, addr, sizeof addr) < 0) {
		__k_close(fd);
		return -1;
	}
	return fd;
}

static void resolv_udp_set_timeout(long fd, long sec)
{
	struct dw_timeval tmo;
	tmo.tv_sec = sec;
	tmo.tv_usec = 0;
	__k_setsockopt((int)fd, SOL_SOCKET, SO_RCVTIMEO, &tmo, sizeof tmo);
}

static long resolv_udp_send(long fd, const void *buf, long len)
{
	ssize_t n = __k_sendto((int)fd, buf, (size_t)len, 0, 0, 0);
	return n < 0 ? -(long)__darwin_errno() : (long)n;
}

static long resolv_udp_recv(long fd, void *buf, long len)
{
	ssize_t n = __k_recvfrom((int)fd, buf, (size_t)len, 0, 0, 0);
	return n < 0 ? -(long)__darwin_errno() : (long)n;
}

static void resolv_udp_close(long fd)
{
	__k_close((int)fd);
}

#include "../resolv_posix.inc"

// NOLINTEND(misc-include-cleaner)
