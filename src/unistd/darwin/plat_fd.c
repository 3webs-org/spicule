/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin implementation of src/internal/plat_fd.h over libsystem_kernel
 * (see darwin/kern.h). Shape and handle boxing match the Linux backend:
 * read()/write() already report EOF as 0 and the kernel already raises
 * SIGPIPE, so none of plat_fd.h's NT-specific interpretation applies.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include "plat_fd.h"
#include "darwin/kern.h"
#include "darwin/abi.h"

int __plat_close(__plat_handle_t h)
{
	return __k_close(__darwin_unbox(h)) < 0 ? __darwin_fail() : 0;
}

ssize_t __plat_read(__plat_handle_t h, void *buf, size_t count)
{
	ssize_t n = __k_read(__darwin_unbox(h), buf, count);
	return n < 0 ? __darwin_fail() : n;
}

ssize_t __plat_pread(__plat_handle_t h, void *buf, size_t count, off_t off)
{
	ssize_t n = __k_pread(__darwin_unbox(h), buf, count, off);
	return n < 0 ? __darwin_fail() : n;
}

ssize_t __plat_write(__plat_handle_t h, const void *buf, size_t count, int append)
{
	ssize_t n;
	(void)append;
	n = __k_write(__darwin_unbox(h), buf, count);
	return n < 0 ? __darwin_fail() : n;
}

/* A zero-length write transfers nothing, so it is not "past the maximum
 * offset" (pwrite.html's [EFBIG] applies when nbyte is greater than 0);
 * XNU reports EFBIG for it anyway. */
ssize_t __plat_pwrite(__plat_handle_t h, const void *buf, size_t count, off_t off)
{
	ssize_t n;
	if (!count) return 0;
	n = __k_pwrite(__darwin_unbox(h), buf, count, off);
	return n < 0 ? __darwin_fail() : n;
}

long long __plat_seek_query(__plat_handle_t h, int at_eof)
{
	int fd = __darwin_unbox(h);
	long long cur, end;
	cur = __k_lseek(fd, 0, DW_SEEK_CUR);
	if (cur < 0) return __darwin_fail();
	if (!at_eof) return cur;
	end = __k_lseek(fd, 0, DW_SEEK_END);
	if (end < 0) return __darwin_fail();
	__k_lseek(fd, cur, DW_SEEK_SET);
	return end;
}

int __plat_seek_set(__plat_handle_t h, long long target)
{
	return __k_lseek(__darwin_unbox(h), target, DW_SEEK_SET) < 0 ? __darwin_fail() : 0;
}

int __plat_dup(__plat_handle_t h, int inheritable, __plat_handle_t *out)
{
	int fd = __k_fcntl(__darwin_unbox(h), inheritable ? DW_F_DUPFD : DW_F_DUPFD_CLOEXEC, 0);
	if (fd < 0) return __darwin_fail();
	*out = __darwin_box(fd);
	return 0;
}

int __plat_dup_to(__plat_handle_t h, int newfd, __plat_handle_t old, int inheritable, __plat_handle_t *out)
{
	int oldfd = __darwin_unbox(h);
	(void)old;
	if (oldfd != newfd && __k_dup2(oldfd, newfd) < 0) return __darwin_fail();
	if (__k_fcntl(newfd, DW_F_SETFD, inheritable ? 0 : DW_FD_CLOEXEC) < 0) {
		int e = __darwin_errno();
		if (oldfd != newfd) __k_close(newfd);
		errno = e;
		return -1;
	}
	*out = __darwin_box(newfd);
	return 0;
}

void __plat_set_cloexec(__plat_handle_t h, int cloexec)
{
	__k_fcntl(__darwin_unbox(h), DW_F_SETFD, cloexec ? DW_FD_CLOEXEC : 0);
}

// NOLINTEND(misc-include-cleaner)
