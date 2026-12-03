/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <errno.h>
#include "plat_stdio.h"

static int final_dot_component(const char *path)
    __attribute__((nonnull(1)));
static int final_dot_component(const char *path)
{
	const char *end = path + strlen(path), *start;
	while (end > path && (end[-1] == '/' || end[-1] == '\\')) end--;
	start = end;
	while (start > path && start[-1] != '/' && start[-1] != '\\') start--;
	return (end - start == 1 && start[0] == '.') ||
	       (end - start == 2 && start[0] == '.' && start[1] == '.');
}

int renameat(int olddirfd, const char *old, int newdirfd, const char *new)
{
	/* POSIX requires EINVAL when old or new names a terminal "." or "..";
	 * everything else is backend-specific and lives in __plat_rename(). */
	if (final_dot_component(old) || final_dot_component(new)) {
		errno = EINVAL;
		return -1;
	}
	return __plat_rename(olddirfd, old, newdirfd, new);
}

int rename(const char *old, const char *new) { return renameat(AT_FDCWD, old, AT_FDCWD, new); }
