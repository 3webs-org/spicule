/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin's __plat_rename(): renameat(2), as on Linux.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include "plat_stdio.h"
#include "darwin/kern.h"
#include "darwin/xlate.h"

int __plat_rename(int olddirfd, const char *old, int newdirfd, const char *new)
{
	int rold = __darwin_dirfd(olddirfd, old), rnew;
	if (rold == -1) return -1;
	rnew = __darwin_dirfd(newdirfd, new);
	if (rnew == -1) return -1;
	return __k_renameat(rold, old, rnew, new) < 0 ? __darwin_fail() : 0;
}

// NOLINTEND(misc-include-cleaner)
