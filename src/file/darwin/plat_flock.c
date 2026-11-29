/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin implementation of src/internal/plat_flock.h: flock(2), whose
 * LOCK_* values are the same as spicule's.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <sys/file.h>
#include "plat_flock.h"
#include "darwin/kern.h"

int __plat_flock_lock(__plat_handle_t h, int nb, int exclusive)
{
	int op = (exclusive ? LOCK_EX : LOCK_SH) | (nb ? LOCK_NB : 0);
	return __k_flock(__darwin_unbox(h), op) < 0 ? __darwin_fail() : 0;
}

int __plat_flock_unlock(__plat_handle_t h)
{
	return __k_flock(__darwin_unbox(h), LOCK_UN) < 0 ? __darwin_fail() : 0;
}

// NOLINTEND(misc-include-cleaner)
