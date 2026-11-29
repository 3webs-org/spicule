/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin page source for the generic heap (plat_malloc_generic.h):
 * anonymous private mmap() through libsystem_kernel, the same shape as
 * the Linux backend. libsystem_malloc is never involved.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include "plat_pages.h"
#include "unsafe_pointer.h"
#include "darwin/kern.h"
#include "darwin/abi.h"

withtok(platform_pages_allocated)
void *__plat_pages_alloc(size_t n)
{
	void *p = __k_mmap(0, n, DW_PROT_READ | DW_PROT_WRITE, DW_MAP_PRIVATE | DW_MAP_ANON, -1, 0);
	if (p == DW_MAP_FAILED) return 0;
	return unsafe_assume_valid_pointer(p);
}

void __plat_pages_free(void *p consume(platform_pages_allocated), size_t n)
{
	__k_munmap(p, n);
}

#include "plat_malloc_generic.h"

// NOLINTEND(misc-include-cleaner)
