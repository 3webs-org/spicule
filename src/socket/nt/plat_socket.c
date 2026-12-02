/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * NT implementation of src/internal/plat_socket.h -- see that header for
 * the contract each function makes and for why this file also carries
 * __afd_open()/__afd_ioctl() (declared in src/internal/afd.h), not just
 * the __plat_sock_* pair.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <signal.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include "libc.h"
#include "afd.h"
#include "plat_socket.h"
#include "plat_fd.h"

/* Wine's AFD server uses Winsock addresses for TLI bind/name requests
 * and its own operations for send, accept, shutdown and socket options. */
#define WINE_AFD_REQUEST(n) (0x120000u | ((n) << 2))
#define WINE_AFD_ACCEPT WINE_AFD_REQUEST(201)
#define WINE_AFD_CONNECT WINE_AFD_REQUEST(203)
#define WINE_AFD_SHUTDOWN WINE_AFD_REQUEST(204)
#define WINE_AFD_RECVMSG WINE_AFD_REQUEST(205)
#define WINE_AFD_SENDMSG WINE_AFD_REQUEST(206)
#define WINE_AFD_GETPEERNAME WINE_AFD_REQUEST(216)
#define WINE_AFD_REUSEADDR WINE_AFD_REQUEST(234)
#define WINE_AFD_SET_RCVTIMEO WINE_AFD_REQUEST(231)
#define WINE_AFD_GET_RCVTIMEO WINE_AFD_REQUEST(232)
#define WINE_AFD_GET_RCVBUF WINE_AFD_REQUEST(230)
#define WINE_AFD_GET_SNDBUF WINE_AFD_REQUEST(236)
#define WINE_AFD_FIONBIO WINE_AFD_REQUEST(209)
#define WINE_AFD_SOCKETPAIR_DGRAM WINE_AFD_REQUEST(305)
#define WINE_AFD_RECV_NORMAL 0x20
#define WINE_AFD_RECV_OOB 0x40
#define WINE_AFD_RECV_PEEK 0x80

struct wine_afd_sendmsg {
	uint64_t address;
	uint32_t address_length;
	uint32_t flags;
	int32_t force_async;
	uint32_t count;
	uint64_t buffers;
};
typedef char wine_afd_sendmsg_size[sizeof(struct wine_afd_sendmsg) == 32 ? 1 : -1];

struct wine_afd_recvmsg {
	uint64_t control;
	uint64_t address;
	uint64_t address_length;
	uint64_t flags;
	int32_t force_async;
	uint32_t count;
	uint64_t buffers;
};
typedef char wine_afd_recvmsg_size[sizeof(struct wine_afd_recvmsg) == 48 ? 1 : -1];

/* Open a fresh \Device\Afd\Endpoint handle carrying the AF_INET/
 * SOCK_STREAM transport ("\Device\Tcp") -- a FILE_FULL_EA_INFORMATION
 * named "AfdOpenPacketXX" whose value is an AFD_OPEN_PACKET naming the
 * transport device. See src/internal/afd.h's socket-creation banner for
 * the layout. Wine's socket-pair request starts with two control
 * endpoints, opened without an EA by passing socktype zero. */
int __afd_open(HANDLE *out, int socktype)
{
	/* The shape is read once and passed to both calls, so the buffer's
	 * declared size and its contents cannot come from two different
	 * answers -- a mismatch here would be a heap overflow, not a wrong
	 * packet. */
	int shape = __nt_running_under_wine() ? AFD_SHAPE_TLI : __afd_open_shape();
	unsigned long ea_size = socktype ? __afd_open_ea_size_for(shape) : 0;
	char *buf = 0;
	UNICODE_STRING devname;
	OBJECT_ATTRIBUTES oa;
	IO_STATUS_BLOCK io;
	HANDLE h = 0;
	NTSTATUS st;

	if (ea_size) {
		buf = malloc(ea_size);
		if (!buf) { errno = ENOMEM; return -1; }
		__afd_build_open_ea_for(shape, socktype, buf);
	}

	/* \Device\Afd\Endpoint (dllmain.c's DevName; see afd.h banner). */
	{
		static const WCHAR endpoint[] = AFD_ENDPOINT_DEVICE;
		devname.Length = (unsigned short)((sizeof(endpoint) / sizeof(WCHAR) - 1) * sizeof(WCHAR));
		devname.MaximumLength = devname.Length + sizeof(WCHAR);
		devname.Buffer = (WCHAR *)endpoint;
	}
	InitializeObjectAttributes(&oa, &devname, OBJ_CASE_INSENSITIVE, 0, 0);

	/* FILE_SYNCHRONOUS_IO_NONALERT: this project's house style for every
	 * handle the AFD ioctls below wait on synchronously, reusing the
	 * NtWaitForSingleObject-on-STATUS_PENDING pattern every other __FD_*
	 * type relies on, rather than ReactOS's per-call-event scheme. */
	st = NtCreateFile(&h, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &io, 0, 0,
	                  FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN_IF,
	                  shape == AFD_SHAPE_TLI ? 0 : FILE_SYNCHRONOUS_IO_NONALERT, buf, ea_size);
	free(buf);
	if (!NT_SUCCESS(st)) return __set_errno_status(st);
	*out = h;
	return 0;
}

/* Issue one AFD ioctl and wait for it to finish. Wine signals the
 * per-request event, while native AFD can be waited on directly.
 * Returns the raw NTSTATUS: several other
 * src/socket/ files call this directly and interpret specific status
 * values themselves, so unlike every other function here this one cannot
 * collapse its result to errno. */
NTSTATUS __afd_ioctl(HANDLE h, ULONG code, void *in, ULONG inlen, void *out, ULONG outlen, IO_STATUS_BLOCK *io_out)
{
	IO_STATUS_BLOCK io;
	HANDLE event = 0;
	NTSTATUS st;

	if (__nt_running_under_wine()) {
		OBJECT_ATTRIBUTES attributes;
		InitializeObjectAttributes(&attributes, 0, 0, 0, 0);
		st = NtCreateEvent(&event, EVENT_ALL_ACCESS, &attributes, SynchronizationEvent, FALSE);
		if (!NT_SUCCESS(st)) return st;
	}
	io.Status = 0; io.Information = 0;
	st = NtDeviceIoControlFile(h, event, 0, 0, &io, code, in, inlen, out, outlen);
	if (st == STATUS_PENDING) {
		NtWaitForSingleObject(event ? event : h, 0, 0);
		st = io.Status;
	}
	if (event) NtClose(event);
	if (io_out) *io_out = io;
	return st;
}

/* recv(): build the AFD_RECV_INFO request (MSG_OOB/MSG_PEEK -> the
 * matching TDI_RECEIVE_* flag) and issue IOCTL_AFD_RECV.
 *
 * A clean disconnect (STATUS_CONNECTION_DISCONNECTED/STATUS_LOCAL_
 * DISCONNECT/STATUS_REMOTE_DISCONNECT) is folded into a 0-byte return
 * HERE, while the real status is in hand: src/internal/errno.c's generic
 * mapping sends all three to ENOTCONN, indistinguishable there from a
 * socket that was never connected and must NOT read back as EOF. */
ssize_t __plat_sock_recv(__plat_handle_t h, void *buf, size_t len, int flags) // NOLINT(bugprone-easily-swappable-parameters) -- positional C interface; parameter names distinguish semantic roles
{
	AFD_WSABUF wb;
	AFD_RECV_INFO ri;
	IO_STATUS_BLOCK io;
	NTSTATUS st;

	wb.len = (unsigned int)len;
	wb.buf = buf;
	ri.BufferArray = &wb;
	ri.BufferCount = 1;
	ri.AfdFlags = 0;
	ri.TdiFlags = 0;
	if (flags & MSG_OOB) ri.TdiFlags |= TDI_RECEIVE_EXPEDITED;
	if (flags & MSG_PEEK) ri.TdiFlags |= TDI_RECEIVE_PEEK;
	if (!ri.TdiFlags) ri.TdiFlags = TDI_RECEIVE_NORMAL;
	if (__nt_running_under_wine()) {
		ri.TdiFlags = flags & MSG_OOB ? WINE_AFD_RECV_OOB : WINE_AFD_RECV_NORMAL;
		if (flags & MSG_PEEK) ri.TdiFlags |= WINE_AFD_RECV_PEEK;
	}

	st = __afd_ioctl(h, IOCTL_AFD_RECV, &ri, sizeof(ri), 0, 0, &io);
	if (st == STATUS_CONNECTION_DISCONNECTED || st == STATUS_LOCAL_DISCONNECT || st == STATUS_REMOTE_DISCONNECT)
		return 0;
	if (st == STATUS_IO_TIMEOUT || (st == STATUS_DEVICE_NOT_READY && __nt_running_under_wine())) {
		errno = EAGAIN;
		return -1;
	}
	if (!NT_SUCCESS(st)) return __set_errno_status(st);
	return (ssize_t)io.Information;
}

/* socket(): open a fresh AFD endpoint via __afd_open() above, a thin
 * __plat_handle_t-shaped wrapper. */
int __plat_socket_open(__plat_handle_t *out, int type)
{
	HANDLE h = 0;

	if (__afd_open(&h, type) < 0) return -1;
	*out = h;
	return 0;
}

/* bind(): build the AFD_BIND_DATA request and issue IOCTL_AFD_BIND. */
int __plat_socket_bind(__plat_handle_t h, int reuseaddr, const struct sockaddr *addr, socklen_t len)
{
	AFD_BIND_DATA bd;
	/* IOCTL_AFD_BIND replies with a TDI_ADDRESS_INFO, 26 bytes for one
	 * AF_INET address -- two bytes more than the request's 24-byte
	 * TRANSPORT_ADDRESS payload, so it does not fit back into `bd`.
	 * Spelled as uint32_t[] to get 4-byte alignment without an
	 * alignment attribute. */
	uint32_t reply[(AFD_TDI_ADDRESS_INFO_SIZE_IP + 3) / 4];
	NTSTATUS st;

	if (__afd_build_bind_request(&bd, reuseaddr ? AFD_SHARE_REUSE : AFD_SHARE_UNIQUE, addr, len) < 0)
		return -1;
	if (__nt_running_under_wine()) {
		struct {
			int32_t reserved;
			struct sockaddr_in address;
		} request = {0};
		struct sockaddr_in response = {0};
		if (reuseaddr) {
			int32_t enable = 1;
			st = __afd_ioctl(h, WINE_AFD_REUSEADDR, &enable, sizeof(enable), 0, 0, 0);
			if (!NT_SUCCESS(st)) return __set_errno_status(st);
		}
		memcpy(&request.address, addr, sizeof(request.address));
		st = __afd_ioctl(h, IOCTL_AFD_BIND, &request, sizeof(request),
			&response, sizeof(response), 0);
		return NT_SUCCESS(st) ? 0 : __set_errno_status(st);
	}

	/* __afd_bind_request_size(), not sizeof(bd): the request is 26 bytes
	 * and sizeof(AFD_BIND_DATA) is 28. IOCTL_AFD_BIND is METHOD_NEITHER,
	 * so the declared length is what afd.sys bounds its read by. */
	st = __afd_ioctl(h, IOCTL_AFD_BIND, &bd, (ULONG)__afd_bind_request_size(),
	                 reply, (ULONG)sizeof(reply), 0);
	if (!NT_SUCCESS(st)) return __set_errno_status(st);
	return 0;
}

/* connect(): build the AFD_CONNECT_INFO request and issue
 * IOCTL_AFD_CONNECT. The wildcard-bind-first step and peer bookkeeping
 * stay in the front door -- this is only the wire-protocol step. */
int __plat_socket_connect(__plat_handle_t h, const struct sockaddr *addr, socklen_t len)
{
	AFD_CONNECT_INFO ci;
	NTSTATUS st;

	/* Built through src/internal/afd.h's AFD_CONNECT_REQ_OFF_*, not
	 * through AFD_CONNECT_INFO's members: see that header's connect
	 * banner for why the address's offset is pointer-sized, and why
	 * ReactOS's AFD_CONNECT_INFO puts it 12 bytes too early on x86_64. */
	memset(&ci, 0, sizeof(ci));
	if (__afd_build_connect_request(&ci, addr, len) < 0) return -1;
	if (__nt_running_under_wine()) {
		struct {
			int32_t address_length;
			int32_t synchronous;
			struct sockaddr_in address;
		} request = {sizeof(struct sockaddr_in), 1, {0}};
		memcpy(&request.address, addr, sizeof(request.address));
		st = __afd_ioctl(h, WINE_AFD_CONNECT, &request, sizeof(request), 0, 0, 0);
		return NT_SUCCESS(st) ? 0 : __set_errno_status(st);
	}

	/* __afd_connect_request_size(), not sizeof(ci): IOCTL_AFD_CONNECT is
	 * METHOD_NEITHER, so the declared length bounds afd.sys's read. */
	st = __afd_ioctl(h, IOCTL_AFD_CONNECT, &ci, (ULONG)__afd_connect_request_size(), 0, 0, 0);
	if (!NT_SUCCESS(st)) return __set_errno_status(st);
	return 0;
}

/* listen(): issue IOCTL_AFD_START_LISTEN. The backlog clamp to SOMAXCONN
 * and the wildcard bind stay in the front door -- `backlog` arrives here
 * already clamped. */
int __plat_socket_listen(__plat_handle_t h, unsigned long backlog)
{
	AFD_LISTEN_DATA ld = {0};
	NTSTATUS st;

	ld.UseSAN = 0;
	ld.UseDelayedAcceptance = 0;
	ld.Backlog = (uint32_t)backlog;

	st = __afd_ioctl(h, IOCTL_AFD_START_LISTEN, &ld, sizeof(ld), 0, 0, 0);
	if (!NT_SUCCESS(st)) return __set_errno_status(st);
	return 0;
}

static int wine_socket_name(HANDLE h, ULONG request, struct sockaddr *addr, socklen_t *len)
    __attribute__((nonnull(3, 4)));
static int wine_socket_name(HANDLE h, ULONG request, struct sockaddr *addr, socklen_t *len)
{
	struct sockaddr_in response = {0};
	IO_STATUS_BLOCK io;
	NTSTATUS st = __afd_ioctl(h, request, 0, 0, &response, sizeof(response), &io);
	socklen_t copied;
	if (!NT_SUCCESS(st)) return __set_errno_status(st);
	if (io.Information != sizeof(response) &&
	    (io.Information != sizeof(response.sin_family) || response.sin_family != AF_UNIX)) {
		errno = EINVAL;
		return -1;
	}
	copied = *len < io.Information ? *len : (socklen_t)io.Information;
	memcpy(addr, &response, copied);
	*len = (socklen_t)io.Information;
	return 0;
}

/* accept(): the two-step AFD sequence, per ReactOS's WSPAccept:
 * IOCTL_AFD_WAIT_FOR_LISTEN blocks until a connection is pending and
 * returns its SequenceNumber plus the peer's TDI address; a *new* AFD
 * endpoint is then opened exactly like socket() does, and
 * IOCTL_AFD_ACCEPT -- issued on the *listening* handle, naming the new
 * endpoint's handle in AFD_ACCEPT_DATA.ListenHandle -- binds the pending
 * connection onto it. */
int __plat_socket_accept(__plat_handle_t h, struct sockaddr *addr, socklen_t *len, __plat_handle_t *out)
{
	AFD_RECEIVED_ACCEPT_DATA recvd;
	AFD_ACCEPT_DATA ad;
	HANDLE newh = 0;
	NTSTATUS st;
	if (__nt_running_under_wine()) {
		uint32_t accepted = 0;
		st = __afd_ioctl(h, WINE_AFD_ACCEPT, 0, 0, &accepted, sizeof(accepted), 0);
		if (!NT_SUCCESS(st)) return __set_errno_status(st);
		newh = (HANDLE)(uintptr_t)accepted;
		if (addr && len && wine_socket_name(newh, WINE_AFD_GETPEERNAME, addr, len) < 0) {
			int saved = errno;
			__plat_close(newh);
			errno = saved;
			return -1;
		}
		*out = newh;
		return 0;
	}

	/* Zeroed before the call: IOCTL_AFD_WAIT_FOR_LISTEN is METHOD_BUFFERED
	 * with an out-only buffer, so the I/O manager copies back exactly
	 * IoStatus.Information bytes and leaves everything past that as the
	 * caller left it -- uninitialised stack unless put there first. */
	memset(&recvd, 0, sizeof recvd);
	st = __afd_ioctl(h, IOCTL_AFD_WAIT_FOR_LISTEN, 0, 0, &recvd, sizeof(recvd), 0);
	if (!NT_SUCCESS(st)) return __set_errno_status(st);

	/* Interpreted here, before any endpoint is created: failing before
	 * __afd_open() keeps accept() all-or-nothing rather than leaking an
	 * endpoint. ECONNABORTED (not EPROTO): the connection is already off
	 * the listen queue and cannot be handed to the caller, which portable
	 * accept loops handle by going round again rather than giving up. */
	if (__afd_accept_reply_addr(&recvd, addr, len) < 0) {
		errno = ECONNABORTED;
		return -1;
	}

	/* SOCK_STREAM: accept() is refused entirely on a SOCK_DGRAM socket
	 * before this backend is ever reached, so this is always a stream
	 * endpoint. */
	if (__afd_open(&newh, SOCK_STREAM) < 0) return -1;

	ad.UseSAN = 0;
	ad.SequenceNumber = recvd.SequenceNumber;
	ad.ListenHandle = newh;

	st = __afd_ioctl(h, IOCTL_AFD_ACCEPT, &ad, sizeof(ad), 0, 0, 0);
	if (!NT_SUCCESS(st)) { __plat_close(newh); return __set_errno_status(st); }

	*out = newh;
	return 0;
}

/* send(): build the AFD_SEND_INFO request (MSG_OOB -> TDI_SEND_EXPEDITED)
 * and issue IOCTL_AFD_SEND.
 *
 * SIGPIPE (unless MSG_NOSIGNAL) is raised HERE, not by the front door
 * testing errno==EPIPE afterward: src/internal/errno.c's generic mapping
 * also sends STATUS_REQUEST_ABORTED to the same ECONNABORTED bucket, but
 * that status must NOT raise SIGPIPE -- only this call, with the real
 * status in hand, can tell them apart. */
ssize_t __plat_sock_send(__plat_handle_t h, const void *buf, size_t len, int flags) // NOLINT(bugprone-easily-swappable-parameters) -- positional C interface; parameter names distinguish semantic roles
{
	AFD_WSABUF wb;
	AFD_SEND_INFO si;
	IO_STATUS_BLOCK io;
	NTSTATUS st;

	wb.len = (unsigned int)len;
	wb.buf = (char *)buf;
	si.BufferArray = &wb;
	si.BufferCount = 1;
	si.AfdFlags = 0;
	si.TdiFlags = (flags & MSG_OOB) ? TDI_SEND_EXPEDITED : 0;

	if (__nt_running_under_wine()) {
		struct wine_afd_sendmsg request = {0};
		request.flags = (flags & MSG_OOB) != 0;
		request.count = 1;
		request.buffers = (uintptr_t)&wb;
		st = __afd_ioctl(h, WINE_AFD_SENDMSG, &request, sizeof(request), 0, 0, &io);
		if (st == STATUS_DEVICE_NOT_READY) { errno = EAGAIN; return -1; }
		if (st == STATUS_BUFFER_OVERFLOW) { errno = EMSGSIZE; return -1; }
	} else {
		st = __afd_ioctl(h, IOCTL_AFD_SEND, &si, sizeof(si), 0, 0, &io);
	}
	if (st == STATUS_CONNECTION_DISCONNECTED || st == STATUS_LOCAL_DISCONNECT ||
	    st == STATUS_REMOTE_DISCONNECT || st == STATUS_CONNECTION_RESET || st == STATUS_CONNECTION_ABORTED) {
		if (!(flags & MSG_NOSIGNAL)) {
			__sig_lock();
			__raise_internal(SIGPIPE);
			__sig_unlock();
		}
		errno = EPIPE;
		return -1;
	}
	if (!NT_SUCCESS(st)) return __set_errno_status(st);
	return (ssize_t)io.Information;
}

/* getsockname(): issue IOCTL_AFD_GET_SOCK_NAME and convert the reply. */
int __plat_socket_getsockname(__plat_handle_t h, struct sockaddr *addr, socklen_t *len)
{
	/* Spelled as uint32_t[] for 4-byte alignment without an alignment
	 * attribute, same as bind()'s reply buffer. */
	uint32_t reply[(AFD_SOCKNAME_RSP_SIZE + 3) / 4];
	NTSTATUS st;
	if (__nt_running_under_wine()) return wine_socket_name(h, IOCTL_AFD_GET_SOCK_NAME, addr, len);

	/* __afd_sockname_reply_size(), not sizeof(reply): the array is rounded
	 * up to a whole uint32_t, and declaring the spare bytes to a
	 * METHOD_NEITHER driver would describe two bytes the reply doesn't have. */
	memset(reply, 0, sizeof reply);
	st = __afd_ioctl(h, IOCTL_AFD_GET_SOCK_NAME, 0, 0, reply,
	                 (ULONG)__afd_sockname_reply_size(), 0);
	if (!NT_SUCCESS(st)) return __set_errno_status(st);

	/* A success that carried no address: a guard, not a real path, since a
	 * well-formed reply always passes. */
	if (__afd_sockname_reply_addr(reply, addr, len) < 0) {
		errno = EINVAL;
		return -1;
	}
	return 0;
}

/* shutdown(): build the AFD_DISCONNECT_INFO request and issue
 * IOCTL_AFD_DISCONNECT. `how` arrives here already known to be one of the
 * three valid values. */
int __plat_socket_shutdown(__plat_handle_t h, int how)
{
	AFD_DISCONNECT_INFO di;
	NTSTATUS st;
	if (__nt_running_under_wine()) {
		st = __afd_ioctl(h, WINE_AFD_SHUTDOWN, &how, sizeof(how), 0, 0, 0);
		return NT_SUCCESS(st) ? 0 : __set_errno_status(st);
	}

	switch (how) {
	case SHUT_RD:   di.DisconnectType = AFD_DISCONNECT_RECV; break;
	case SHUT_WR:   di.DisconnectType = AFD_DISCONNECT_SEND; break;
	case SHUT_RDWR: di.DisconnectType = AFD_DISCONNECT_RECV | AFD_DISCONNECT_SEND; break;
	default: errno = EINVAL; return -1;
	}
	di.Timeout = 0; /* LARGE_INTEGER is a plain LONGLONG here (src/internal/nt.h) */

	st = __afd_ioctl(h, IOCTL_AFD_DISCONNECT, &di, sizeof(di), 0, 0, 0);
	if (!NT_SUCCESS(st)) return __set_errno_status(st);
	return 0;
}

ssize_t __plat_sock_recvfrom(__plat_handle_t h, void *buf, size_t len, int flags,
	struct sockaddr *address, socklen_t *address_len)
{
	AFD_WSABUF buffer;
	struct wine_afd_recvmsg request = {0};
	struct sockaddr_in source = {0};
	int32_t source_len = sizeof(source);
	uint32_t ws_flags = flags & (MSG_OOB | MSG_PEEK);
	IO_STATUS_BLOCK io;
	NTSTATUS status;
	if (!__nt_running_under_wine()) { errno = EOPNOTSUPP; return -1; }
	if (address && !address_len) { errno = EFAULT; return -1; }
	buffer.len = (unsigned int)len;
	buffer.buf = buf;
	request.flags = (uintptr_t)&ws_flags;
	request.count = 1;
	request.buffers = (uintptr_t)&buffer;
	if (address) {
		request.address = (uintptr_t)&source;
		request.address_length = (uintptr_t)&source_len;
	}
	status = __afd_ioctl(h, WINE_AFD_RECVMSG, &request, sizeof(request), 0, 0, &io);
	if (status == STATUS_IO_TIMEOUT || status == STATUS_DEVICE_NOT_READY) { errno = EAGAIN; return -1; }
	if (!NT_SUCCESS(status)) return __set_errno_status(status);
	if (address) {
		size_t copied = *address_len;
		if (source_len < 0 || (size_t)source_len > sizeof(source)) { errno = EIO; return -1; }
		if (copied > (size_t)source_len) copied = (size_t)source_len;
		if (copied && copied <= sizeof(source)) memcpy(address, &source, copied);
		*address_len = (socklen_t)source_len;
	}
	return (ssize_t)io.Information;
}

ssize_t __plat_sock_sendto(__plat_handle_t h, const void *buf, size_t len, int flags,
	const struct sockaddr *address, socklen_t address_len)
{
	AFD_WSABUF buffer;
	struct wine_afd_sendmsg request = {0};
	IO_STATUS_BLOCK io;
	NTSTATUS status;
	if (!__nt_running_under_wine()) { errno = EOPNOTSUPP; return -1; }
	buffer.len = (unsigned int)len;
	buffer.buf = (char *)buf;
	request.address = (uintptr_t)address;
	request.address_length = address_len;
	request.flags = flags & MSG_OOB;
	request.count = 1;
	request.buffers = (uintptr_t)&buffer;
	status = __afd_ioctl(h, WINE_AFD_SENDMSG, &request, sizeof(request), 0, 0, &io);
	if (status == STATUS_DEVICE_NOT_READY) { errno = EAGAIN; return -1; }
	if (status == STATUS_BUFFER_OVERFLOW) { errno = EMSGSIZE; return -1; }
	if (!NT_SUCCESS(status)) return __set_errno_status(status);
	return (ssize_t)io.Information;
}

int __plat_socket_set_rcvtimeo(__plat_handle_t h, const struct timeval *value)
{
	uint32_t milliseconds;
	uint32_t remainder = (uint32_t)(value->tv_usec + 999) / 1000;
	NTSTATUS status;
	if (!__nt_running_under_wine()) { errno = ENOPROTOOPT; return -1; }
	if ((uint64_t)value->tv_sec > (UINT32_MAX - remainder) / 1000) { errno = EOVERFLOW; return -1; }
	milliseconds = (uint32_t)value->tv_sec * 1000 + remainder;
	status = __afd_ioctl(h, WINE_AFD_SET_RCVTIMEO, &milliseconds, sizeof(milliseconds), 0, 0, 0);
	return NT_SUCCESS(status) ? 0 : __set_errno_status(status);
}

int __plat_socket_get_rcvtimeo(__plat_handle_t h, struct timeval *value)
{
	uint32_t milliseconds;
	NTSTATUS status;
	if (!__nt_running_under_wine()) { errno = ENOPROTOOPT; return -1; }
	status = __afd_ioctl(h, WINE_AFD_GET_RCVTIMEO, 0, 0, &milliseconds, sizeof(milliseconds), 0);
	if (!NT_SUCCESS(status)) return __set_errno_status(status);
	value->tv_sec = milliseconds / 1000;
	value->tv_usec = (suseconds_t)(milliseconds % 1000) * 1000;
	return 0;
}

/* Retain the existing fallback for endpoints other than Wine's
 * kernel-backed Unix datagram pairs. */
#define __NT_SOCKBUF_STANDIN 8192 // NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp) -- implementation-reserved namespace, same as every other libc-internal symbol

static int wine_socket_bufsize(__plat_handle_t h, ULONG request)
{
	struct sockaddr address = {0};
	socklen_t length = sizeof(address);
	int value = 0;
	IO_STATUS_BLOCK io = {0};
	NTSTATUS status;

	if (!__nt_running_under_wine() || wine_socket_name(h, IOCTL_AFD_GET_SOCK_NAME, &address, &length) < 0 ||
	    address.sa_family != AF_UNIX) return __NT_SOCKBUF_STANDIN;
	status = __afd_ioctl(h, request, 0, 0, &value, sizeof(value), &io);
	if (!NT_SUCCESS(status)) return __set_errno_status(status);
	if (io.Information != sizeof(value) || value < 0) { errno = EIO; return -1; }
	return value;
}

int __plat_socket_getsndbuf(__plat_handle_t h)
{
	return wine_socket_bufsize(h, WINE_AFD_GET_SNDBUF);
}

int __plat_socket_getrcvbuf(__plat_handle_t h)
{
	return wine_socket_bufsize(h, WINE_AFD_GET_RCVBUF);
}

int __plat_socketpair(int type, __plat_handle_t out[2])
{
	HANDLE first = 0, second = 0;
	uint32_t peer;
	NTSTATUS status;

	if (!__nt_running_under_wine() || (type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)) != SOCK_DGRAM) {
		errno = ENOSYS;
		return -1;
	}
	if (__afd_open(&first, 0) < 0) return -1;
	if (__afd_open(&second, 0) < 0) {
		__plat_close(first);
		return -1;
	}
	peer = (uint32_t)(uintptr_t)second;
	status = __afd_ioctl(first, WINE_AFD_SOCKETPAIR_DGRAM, &peer, sizeof(peer), 0, 0, 0);
	if (NT_SUCCESS(status) && (type & SOCK_NONBLOCK)) {
		uint32_t enabled = 1;
		status = __afd_ioctl(first, WINE_AFD_FIONBIO, &enabled, sizeof(enabled), 0, 0, 0);
		if (NT_SUCCESS(status))
			status = __afd_ioctl(second, WINE_AFD_FIONBIO, &enabled, sizeof(enabled), 0, 0, 0);
	}
	if (!NT_SUCCESS(status)) {
		__plat_close(first);
		__plat_close(second);
		if (status == STATUS_BAD_DEVICE_TYPE || status == STATUS_INVALID_DEVICE_REQUEST ||
		    status == STATUS_NOT_SUPPORTED || status == STATUS_NOT_IMPLEMENTED) {
			errno = ENOSYS;
			return -1;
		}
		return __set_errno_status(status);
	}
	out[0] = first;
	out[1] = second;
	return 0;
}

// NOLINTEND(misc-include-cleaner)
