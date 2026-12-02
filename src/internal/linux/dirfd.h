/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef SPICULE_LINUX_DIRFD_H
#define SPICULE_LINUX_DIRFD_H

#include <fcntl.h>
#include "libc.h"

static inline int linux_dirfd(int dirfd, const char *path)
{
	struct __fd *f;
	/* The kernel ignores dirfd when it resolves an absolute path. */
	if (dirfd == AT_FDCWD || (path && path[0] == '/')) return AT_FDCWD;
	f = __fd_get(dirfd);
	return f ? (int)((long)f->h - 1) : -1;
}

#endif
