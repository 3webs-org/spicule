/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * __handle_path() for Darwin: fcntl(F_GETPATH), which fills a
 * MAXPATHLEN buffer with the descriptor's current path. Darwin has no
 * /proc/self/fd to readlink() the way the Linux backend does.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <string.h>
#include "libc.h"
#include "darwin/kern.h"
#include "darwin/abi.h"

withtok(internal_heap_allocated)
char *__handle_path(HANDLE h)
{
	int fd = __darwin_unbox(h);
	char buf[DW_MAXPATHLEN];
	size_t n, bytes;
	char *r;
	if (fd < 0) { errno = EBADF; return 0; }
	if (__k_fcntl(fd, DW_F_GETPATH, buf) < 0) {
		__darwin_fail();
		return 0;
	}
	n = strnlen(buf, sizeof buf);
	if (!__size_add_checked(n, 1, &bytes)) { errno = ENOMEM; return 0; }
	r = __malloc(bytes);
	if (!r) return 0;
	memcpy(r, buf, n);
	r[n] = 0;
	return r;
}

// NOLINTEND(misc-include-cleaner)
