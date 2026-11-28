/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin implementation of src/internal/plat_dirent.h over
 * __getdirentries64(), the system call Libc's readdir() is built on.
 * Records are <sys/dirent.h>'s 64-bit-inode struct dirent; DT_* values
 * are the same as Linux's.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <stddef.h>
#include <string.h>
#include "plat_dirent.h"
#include "darwin/kern.h"
#include "darwin/abi.h"

struct dw_dirent {
	unsigned long long d_ino;
	unsigned long long d_seekoff;
	unsigned short d_reclen;
	unsigned short d_namlen;
	unsigned char d_type;
	char d_name[];
};
_Static_assert(offsetof(struct dw_dirent, d_name) == 21, "struct dirent (64-bit inode) layout");

ssize_t __plat_dir_read(__plat_handle_t h, void *buf, size_t bufsize, int restart)
{
	int fd = __darwin_unbox(h);
	long long base = 0;
	ssize_t n;
	if (restart && __k_lseek(fd, 0, DW_SEEK_SET) < 0) return __darwin_fail();
	n = __k_getdirentries64(fd, buf, bufsize, &base);
	return n < 0 ? __darwin_fail() : n;
}

int __plat_dir_decode_one(const void *buf, size_t buflen, size_t *pos, struct __dirent_raw *out)
{
	const struct dw_dirent *d;
	size_t n;
	if (*pos + offsetof(struct dw_dirent, d_name) > buflen) return 0;
	d = (const struct dw_dirent *)((const unsigned char *)buf + *pos);
	if (!d->d_reclen || *pos + d->d_reclen > buflen) return 0;
	memset(out, 0, sizeof *out);
	out->ino = (ino_t)d->d_ino;
	out->type = d->d_type;
	n = d->d_namlen < sizeof out->name - 1 ? d->d_namlen : sizeof out->name - 1;
	memcpy(out->name, d->d_name, n);
	out->name[n] = 0;
	*pos += d->d_reclen;
	return 1;
}

// NOLINTEND(misc-include-cleaner)
