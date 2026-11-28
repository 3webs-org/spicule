/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Pseudo-terminal masters for Darwin, the counterpart of
 * src/stdlib/linux/plat_pty.c: /dev/ptmx plus Darwin's TIOCPTYGRANT,
 * TIOCPTYUNLK and TIOCPTYGNAME ioctls, which are what Libc's own
 * grantpt()/unlockpt()/ptsname() issue.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include "libc.h"
#include "darwin/kern.h"
#include "darwin/abi.h"

#define DW_PTYNAME_MAX 128

static int raw_fd(int fd)
{
	struct __fd *f = __fd_get(fd);
	return f ? __darwin_unbox(f->h) : -1;
}

int posix_openpt(int oflag)
{
	return open("/dev/ptmx", oflag);
}

int grantpt(int fd)
{
	int rfd = raw_fd(fd);
	if (rfd < 0) return -1;
	return __k_ioctl(rfd, DW_TIOCPTYGRANT) < 0 ? __darwin_fail() : 0;
}

int unlockpt(int fd)
{
	int rfd = raw_fd(fd);
	if (rfd < 0) return -1;
	return __k_ioctl(rfd, DW_TIOCPTYUNLK) < 0 ? __darwin_fail() : 0;
}

int ptsname_r(int fd, char *buf, size_t buflen)
{
	char name[DW_PTYNAME_MAX];
	size_t n;
	int rfd = raw_fd(fd);
	if (rfd < 0) return errno;
	if (__k_ioctl(rfd, DW_TIOCPTYGNAME, name) < 0) return __darwin_errno();
	n = strnlen(name, sizeof name);
	if (n + 1 > buflen) return ERANGE;
	memcpy(buf, name, n);
	buf[n] = 0;
	return 0;
}

static char ptsname_buf[DW_PTYNAME_MAX];

char *ptsname(int fd)
{
	int e = ptsname_r(fd, ptsname_buf, sizeof ptsname_buf);
	if (e) { errno = e; return 0; }
	return ptsname_buf;
}

// NOLINTEND(misc-include-cleaner)
