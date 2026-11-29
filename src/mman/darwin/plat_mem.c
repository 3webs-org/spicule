/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin implementation of src/internal/plat_mem.h over libsystem_kernel
 * (see darwin/kern.h), mirroring the Linux backend call for call.
 * PROT_* values are the same on Darwin as in spicule's headers; MAP_*
 * flags are not, and are built from DW_* constants here.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <limits.h>
#include <string.h>
#include <sys/mman.h>
#include "plat_mem.h"
#include "unsafe_pointer.h"
#include "darwin/kern.h"
#include "darwin/abi.h"

static int dw_prot(int prot)
{
	return ((prot & PROT_READ) ? DW_PROT_READ : 0) |
	       ((prot & PROT_WRITE) ? DW_PROT_WRITE : 0) |
	       ((prot & PROT_EXEC) ? DW_PROT_EXEC : 0);
}

int __plat_mem_reserve(void **base_inout, size_t len, int prot)
{
	void *p = __k_mmap(*base_inout, len, dw_prot(prot), DW_MAP_PRIVATE | DW_MAP_ANON, -1, 0);
	if (p == DW_MAP_FAILED) return __darwin_fail();
	*base_inout = unsafe_assume_valid_pointer(p);
	return 0;
}

int __plat_mem_commit_fixed(void *base, size_t len, int prot)
{
	void *p = __k_mmap(base, len, dw_prot(prot), DW_MAP_PRIVATE | DW_MAP_ANON | DW_MAP_FIXED, -1, 0);
	return p == DW_MAP_FAILED ? __darwin_fail() : 0;
}

int __plat_mem_decommit(void *base, size_t len)
{
	return __k_munmap(base, len) < 0 ? __darwin_fail() : 0;
}

int __plat_mem_release(void *base, size_t len)
{
	return __k_munmap(base, len) < 0 ? __darwin_fail() : 0;
}

int __plat_mem_protect(void *addr, size_t len, int prot)
{
	return __k_mprotect(addr, len, dw_prot(prot)) < 0 ? __darwin_fail() : 0;
}

int __plat_mem_lock(void *addr, size_t len)
{
	return __k_mlock(addr, len) < 0 ? __darwin_fail() : 0;
}

int __plat_mem_unlock(void *addr, size_t len)
{
	return __k_munlock(addr, len) < 0 ? __darwin_fail() : 0;
}

/* XNU's unified buffer cache keeps bytes written past EOF in a shared
 * mapping's last page and shows them to the next mapping of the same file
 * (measured with the system's own mmap(): a reopened, remapped file read
 * back the earlier write). mmap.html requires that partial page to be
 * zero-filled on every mapping, so a writable shared view clears it
 * here, the same repair the NT backend makes for Wine's cache. The file
 * is not extended: the bytes lie past its size. */
int __plat_mem_map_file(__plat_handle_t fh, int prot, int flags, off_t off,
                        size_t viewbytes, void **base_inout)
{
	int shared = (flags & MAP_SHARED) != 0;
	long long eof = -1;
	void *p;
	if (shared && (prot & PROT_WRITE)) {
		struct dw_stat st;
		if (__k_fstat(__darwin_unbox(fh), &st) == 0) eof = st.st_size;
	}
	p = __k_mmap(*base_inout, viewbytes, dw_prot(prot), shared ? DW_MAP_SHARED : DW_MAP_PRIVATE,
	             __darwin_unbox(fh), off);
	if (p == DW_MAP_FAILED) {
		errno = __darwin_errno() == ENOMEM ? ENOMEM : ENOTSUP;
		return -1;
	}
	p = unsafe_assume_valid_pointer(p);
	if (eof > off && (unsigned long long)(eof - off) < viewbytes) {
		size_t tail = (size_t)(eof - off);
		size_t page = (size_t)PAGESIZE;
		size_t end = (tail + page - 1) & ~(page - 1);
		if (end > viewbytes) end = viewbytes;
		if (end > tail) memset((char *)p + tail, 0, end - tail);
	}
	*base_inout = p;
	return 0;
}

int __plat_mem_unmap_view(void *base, size_t len)
{
	return __k_munmap(base, len) < 0 ? __darwin_fail() : 0;
}

int __plat_mem_flush_view(void *addr, size_t len, __plat_handle_t writeback)
{
	(void)writeback;
	return __k_msync(addr, len, DW_MS_SYNC) < 0 ? __darwin_fail() : 0;
}

// NOLINTEND(misc-include-cleaner)
