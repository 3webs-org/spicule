/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin implementation of src/internal/plat_socket.h, mirroring
 * src/socket/linux/plat_socket.c.
 *
 * spicule's SOL_SOCKET, SO_* and MSG_* values are the BSD ones Darwin
 * uses, except MSG_NOSIGNAL. The address structures differ: a BSD
 * sockaddr begins with a length byte and a one-byte family where
 * spicule's begins with a 16-bit family, so every address crossing this
 * seam is rewritten in a local copy. Darwin has no accept4(); accepted
 * descriptors start without close-on-exec, as the Linux backend's
 * accept4(..., 0) also leaves them.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include "libc.h"
#include "plat_socket.h"
#include "darwin/kern.h"
#include "darwin/abi.h"

#define DW_MSG_NOSIGNAL 0x80000
#define DW_SOCKADDR_MAX 128

static int dw_msg_flags(int flags)
{
	int out = flags & (MSG_OOB | MSG_PEEK | MSG_DONTROUTE | MSG_EOR | MSG_TRUNC | MSG_CTRUNC | MSG_WAITALL);
	if (flags & MSG_NOSIGNAL) out |= DW_MSG_NOSIGNAL;
	return out;
}

/* spicule {u16 family, data...} -> BSD {u8 len, u8 family, data...}. */
static int addr_to_darwin(const struct sockaddr *in, socklen_t len, unsigned char *out)
	__attribute__((nonnull(3)));
static int addr_to_darwin(const struct sockaddr *in, socklen_t len, unsigned char *out)
{
	if (!in || len < sizeof(sa_family_t) || len > DW_SOCKADDR_MAX) { errno = EINVAL; return -1; }
	memcpy(out, in, len);
	out[0] = (unsigned char)len;
	out[1] = (unsigned char)in->sa_family;
	return 0;
}

/* BSD -> spicule, into the caller's buffer of *len bytes, updating *len
 * to the address's full length as getsockname()/accept() report it. */
static void addr_from_darwin(const unsigned char *in, unsigned inlen, struct sockaddr *out,
                             socklen_t *len) __attribute__((nonnull(1)));
static void addr_from_darwin(const unsigned char *in, unsigned inlen, struct sockaddr *out,
                             socklen_t *len)
{
	unsigned char tmp[DW_SOCKADDR_MAX];
	size_t n;
	if (!out || !len) return;
	if (inlen > sizeof tmp) inlen = sizeof tmp;
	memcpy(tmp, in, inlen);
	if (inlen >= 2) {
		sa_family_t fam = in[1];
		memcpy(tmp, &fam, sizeof fam);
	}
	n = inlen < *len ? inlen : *len;
	memcpy(out, tmp, n);
	*len = (socklen_t)inlen;
}

ssize_t __plat_sock_recv(__plat_handle_t h, void *buf, size_t len, int flags)
{
	ssize_t n = __k_recvfrom(__darwin_unbox(h), buf, len, dw_msg_flags(flags), 0, 0);
	return n < 0 ? __darwin_fail() : n;
}

ssize_t __plat_sock_send(__plat_handle_t h, const void *buf, size_t len, int flags)
{
	ssize_t n = __k_sendto(__darwin_unbox(h), buf, len, dw_msg_flags(flags), 0, 0);
	return n < 0 ? __darwin_fail() : n;
}

ssize_t __plat_sock_recvfrom(__plat_handle_t h, void *buf, size_t len, int flags,
	struct sockaddr *address, socklen_t *address_len)
{
	unsigned char native[DW_SOCKADDR_MAX];
	unsigned size = sizeof(native);
	ssize_t n;
	if (!address) return __plat_sock_recv(h, buf, len, flags);
	n = __k_recvfrom(__darwin_unbox(h), buf, len, dw_msg_flags(flags), native, &size);
	if (n < 0) return __darwin_fail();
	addr_from_darwin(native, size, address, address_len);
	return n;
}

ssize_t __plat_sock_sendto(__plat_handle_t h, const void *buf, size_t len, int flags,
	const struct sockaddr *address, socklen_t address_len)
{
	unsigned char native[DW_SOCKADDR_MAX];
	ssize_t n;
	if (addr_to_darwin(address, address_len, native) < 0) return -1;
	n = __k_sendto(__darwin_unbox(h), buf, len, dw_msg_flags(flags), native, address_len);
	return n < 0 ? __darwin_fail() : n;
}

int __plat_socket_set_rcvtimeo(__plat_handle_t h, const struct timeval *value)
{
	struct dw_timeval native = {value->tv_sec, (int)value->tv_usec};
	if (__k_setsockopt(__darwin_unbox(h), SOL_SOCKET, SO_RCVTIMEO, &native, sizeof(native)) < 0)
		return __darwin_fail();
	return 0;
}

int __plat_socket_get_rcvtimeo(__plat_handle_t h, struct timeval *value)
{
	struct dw_timeval native;
	unsigned size = sizeof(native);
	if (__k_getsockopt(__darwin_unbox(h), SOL_SOCKET, SO_RCVTIMEO, &native, &size) < 0)
		return __darwin_fail();
	value->tv_sec = native.tv_sec;
	value->tv_usec = native.tv_usec;
	return 0;
}

int __plat_socket_open(__plat_handle_t *out, int type)
{
	int dgram = type == SOCK_DGRAM;
	int fd = __k_socket(AF_INET, dgram ? SOCK_DGRAM : SOCK_STREAM, dgram ? IPPROTO_UDP : IPPROTO_TCP);
	if (fd < 0) return __darwin_fail();
	*out = __darwin_box(fd);
	return 0;
}

int __plat_socket_bind(__plat_handle_t h, int reuseaddr, const struct sockaddr *addr, socklen_t len)
{
	unsigned char da[DW_SOCKADDR_MAX];
	int fd = __darwin_unbox(h);
	if (reuseaddr) {
		int one = 1;
		if (__k_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) < 0) return __darwin_fail();
	}
	if (addr_to_darwin(addr, len, da) < 0) return -1;
	return __k_bind(fd, da, len) < 0 ? __darwin_fail() : 0;
}

int __plat_socket_connect(__plat_handle_t h, const struct sockaddr *addr, socklen_t len)
{
	unsigned char da[DW_SOCKADDR_MAX];
	if (addr_to_darwin(addr, len, da) < 0) return -1;
	return __k_connect(__darwin_unbox(h), da, len) < 0 ? __darwin_fail() : 0;
}

int __plat_socket_listen(__plat_handle_t h, unsigned long backlog)
{
	return __k_listen(__darwin_unbox(h), backlog > 0x7fffffffUL ? 0x7fffffff : (int)backlog) < 0
	       ? __darwin_fail() : 0;
}

int __plat_socket_accept(__plat_handle_t h, struct sockaddr *addr, socklen_t *len, __plat_handle_t *out)
{
	unsigned char da[DW_SOCKADDR_MAX];
	unsigned dlen = sizeof da;
	int fd = __k_accept(__darwin_unbox(h), da, &dlen);
	if (fd < 0) return __darwin_fail();
	addr_from_darwin(da, dlen, addr, len);
	*out = __darwin_box(fd);
	return 0;
}

int __plat_socket_getsockname(__plat_handle_t h, struct sockaddr *addr, socklen_t *len)
{
	unsigned char da[DW_SOCKADDR_MAX];
	unsigned dlen = sizeof da;
	if (__k_getsockname(__darwin_unbox(h), da, &dlen) < 0) return __darwin_fail();
	addr_from_darwin(da, dlen, addr, len);
	return 0;
}

int __plat_socket_shutdown(__plat_handle_t h, int how)
{
	return __k_shutdown(__darwin_unbox(h), how) < 0 ? __darwin_fail() : 0;
}

static int getbuf(__plat_handle_t h, int optname)
{
	int v = 0;
	unsigned sz = sizeof v;
	if (__k_getsockopt(__darwin_unbox(h), SOL_SOCKET, optname, &v, &sz) < 0) return __darwin_fail();
	return v;
}

int __plat_socket_getsndbuf(__plat_handle_t h)
{
	return getbuf(h, SO_SNDBUF);
}

int __plat_socket_getrcvbuf(__plat_handle_t h)
{
	return getbuf(h, SO_RCVBUF);
}

int __plat_socketpair(int type, __plat_handle_t out[2])
{
	int sv[2];
	if (__k_socketpair(AF_UNIX, type & 0xf, 0, sv) < 0) return __darwin_fail();
	out[0] = __darwin_box(sv[0]);
	out[1] = __darwin_box(sv[1]);
	return 0;
}

// NOLINTEND(misc-include-cleaner)
