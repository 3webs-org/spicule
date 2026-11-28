/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin implementation of src/internal/plat_ioctl.h, mirroring
 * src/ioctl/linux/plat_ioctl.c with Darwin's ioctl numbers. struct
 * winsize has the same layout on both.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <errno.h>
#include "plat_ioctl.h"
#include "darwin/kern.h"
#include "darwin/abi.h"

int __plat_fionread_pipe(__plat_handle_t h, int *out)
{
	int n = 0;
	if (__k_ioctl(__darwin_unbox(h), DW_FIONREAD, &n) < 0) return __darwin_fail();
	*out = n;
	return 0;
}

int __plat_file_eof_and_pos(__plat_handle_t h, long long *eof, long long *pos)
{
	struct dw_stat st;
	int fd = __darwin_unbox(h);
	long long off;
	if (__k_fstat(fd, &st) < 0) return __darwin_fail();
	off = __k_lseek(fd, 0, DW_SEEK_CUR);
	if (off < 0) return __darwin_fail();
	*eof = st.st_size;
	*pos = off;
	return 0;
}

int __plat_tiocgwinsz(__plat_handle_t h, struct winsize *ws)
{
	return __k_ioctl(__darwin_unbox(h), DW_TIOCGWINSZ, ws) < 0 ? __darwin_fail() : 0;
}

// NOLINTEND(misc-include-cleaner)
