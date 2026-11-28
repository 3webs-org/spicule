/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin startup fd-table population and __handle_type(), mirroring
 * src/internal/linux/plat_fd_init.c: classify each inherited descriptor
 * by fstat()'s S_IFMT (the bit values are the same on Darwin and in
 * spicule) and install it with its F_GETFL/F_GETFD state.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <fcntl.h>
#include <string.h>
#include "libc.h"
#include "unsafe_pointer.h"
#include "darwin/kern.h"
#include "darwin/abi.h"

static int classify_fd(int fd)
{
	struct dw_stat st;
	memset(&st, 0, sizeof st);
	if (__k_fstat(fd, &st) < 0) return __FD_UNKNOWN;
	switch (st.st_mode & DW_S_IFMT) {
	case DW_S_IFDIR:  return __FD_DIR;
	case DW_S_IFIFO:  return __FD_PIPE;
	case DW_S_IFCHR:  return __FD_CHAR;
	case DW_S_IFSOCK: return __FD_SOCKET;
	default:          return __FD_FILE;
	}
}

int __handle_type(HANDLE h)
{
	int fd = __darwin_unbox(h);
	if (fd < 0) return __FD_UNKNOWN;
	return classify_fd(fd);
}

static unsigned spicule_open_flags(int dwfl)
{
	unsigned flags = 0;
	switch (dwfl & DW_O_ACCMODE) {
	case DW_O_WRONLY: flags = O_WRONLY; break;
	case DW_O_RDWR: flags = O_RDWR; break;
	default: flags = O_RDONLY; break;
	}
	if (dwfl & DW_O_APPEND) flags |= O_APPEND;
	if (dwfl & DW_O_NONBLOCK) flags |= O_NONBLOCK;
	return flags;
}

static void install_std(int fd)
{
	int type = classify_fd(fd);
	if (type == __FD_UNKNOWN) return;
	__fd_install_at(fd, unsafe_assume_valid_pointer(__darwin_box(fd)),
	                fd == 0 ? O_RDONLY : O_WRONLY, type);
}

static void install_inherited(void)
{
	int fd;
	for (fd = 3; fd < FD_MAX; fd++) {
		int fdflags = __k_fcntl(fd, DW_F_GETFD);
		int flflags;
		unsigned flags;
		int type;
		if (fdflags < 0) continue;
		type = classify_fd(fd);
		if (type == __FD_UNKNOWN) continue;
		flflags = __k_fcntl(fd, DW_F_GETFL);
		flags = flflags < 0 ? 0 : spicule_open_flags(flflags);
		if (fdflags & DW_FD_CLOEXEC) flags |= O_CLOEXEC;
		__fd_install_at(fd, unsafe_assume_valid_pointer(__darwin_box(fd)), flags, type);
	}
}

void __fd_init(void)
{
	install_std(0);
	install_std(1);
	install_std(2);
	install_inherited();
}

// NOLINTEND(misc-include-cleaner)
