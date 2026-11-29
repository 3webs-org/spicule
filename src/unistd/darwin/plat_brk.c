/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * brk()/sbrk() for Darwin, which has no program break at all. The break
 * is emulated in one address range reserved on first use (PROT_NONE, so
 * it costs nothing until used) and made readable and writable as it
 * grows, the shape Darwin's own Libc emulation has. Growth past the
 * reservation fails with ENOMEM, as running into a mapping would.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <errno.h>
#include <stdint.h>
#include <unistd.h>
#include "unsafe_pointer.h"
#include "darwin/kern.h"
#include "darwin/abi.h"

#define BRK_RESERVE ((uintptr_t)256 << 20)

static uintptr_t brk_base, brk_cur, brk_committed;

static int init_brk(void)
{
	void *p;
	if (brk_base) return 0;
	p = __k_mmap(0, BRK_RESERVE, DW_PROT_NONE, DW_MAP_PRIVATE | DW_MAP_ANON, -1, 0);
	if (p == DW_MAP_FAILED) { errno = ENOMEM; return -1; }
	brk_base = brk_cur = brk_committed = (uintptr_t)p;
	return 0;
}

int brk(void *addr)
{
	uintptr_t want = (uintptr_t)addr;
	long page = sysconf(_SC_PAGESIZE);
	if (init_brk() < 0) return -1;
	if (want < brk_base || want - brk_base > BRK_RESERVE) { errno = ENOMEM; return -1; }
	if (want > brk_committed) {
		uintptr_t top = (want + (uintptr_t)page - 1) & ~((uintptr_t)page - 1);
		if (__k_mprotect(unsafe_assume_valid_pointer((void *)brk_committed),
		                 top - brk_committed, DW_PROT_READ | DW_PROT_WRITE) < 0) {
			errno = ENOMEM;
			return -1;
		}
		brk_committed = top;
	}
	brk_cur = want;
	return 0;
}

void *sbrk(intptr_t increment)
{
	uintptr_t old;
	if (init_brk() < 0) return (void *)-1;
	old = brk_cur;
	if (increment == 0) return unsafe_assume_valid_pointer((void *)old);
	if ((increment > 0 && old + (uintptr_t)increment < old) ||
	    (increment < 0 && old + (uintptr_t)increment > old)) {
		errno = ENOMEM;
		return (void *)-1;
	}
	if (brk(unsafe_assume_valid_pointer((void *)(old + (uintptr_t)increment))) < 0)
		return (void *)-1;
	return unsafe_assume_valid_pointer((void *)old);
}

// NOLINTEND(misc-include-cleaner)
