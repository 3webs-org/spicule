/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin implementation of src/internal/plat_fcntl.h, mirroring
 * src/fcntl/linux/plat_fcntl.c. open flags go through
 * __darwin_open_flags(); record locks use Darwin's struct flock, whose
 * field order and lock-type values differ from Linux's; preallocation is
 * F_PREALLOCATE plus ftruncate(), Darwin having no fallocate().
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include "libc.h"
#include "plat_fcntl.h"
#include "darwin/kern.h"
#include "darwin/abi.h"
#include "darwin/xlate.h"

static int fd_type(const struct dw_stat *st) __attribute__((nonnull(1)));
static int fd_type(const struct dw_stat *st)
{
	switch (st->st_mode & DW_S_IFMT) {
	case DW_S_IFDIR:  return __FD_DIR;
	case DW_S_IFIFO:  return __FD_PIPE;
	case DW_S_IFCHR:  return __FD_CHAR;
	case DW_S_IFSOCK: return __FD_SOCKET;
	default:          return __FD_FILE;
	}
}

int __plat_open(int dirfd, const char *path, int flags, unsigned mode,
                __plat_handle_t *out, int *typeout, int *vfsout, int *vfsnativeout)
{
	struct dw_stat st;
	int rd, fd;
	(void)vfsout; (void)vfsnativeout;
	rd = __darwin_dirfd(dirfd, path);
	if (rd == -1) return -1;
	fd = __k_openat(rd, path, __darwin_open_flags(flags), mode);
	if (fd < 0) return __darwin_fail();
	if (__k_fstat(fd, &st) < 0) {
		int e = __darwin_errno();
		__k_close(fd);
		errno = e;
		return -1;
	}
	*typeout = fd_type(&st);
	*out = __darwin_box(fd);
	return 0;
}

static int lock_op(__plat_handle_t h, int cmd, short type, long long off, long long len,
                   struct dw_flock *fl) __attribute__((nonnull(6)));
static int lock_op(__plat_handle_t h, int cmd, short type, long long off, long long len,
                   struct dw_flock *fl)
{
	memset(fl, 0, sizeof *fl);
	fl->l_type = type;
	fl->l_whence = DW_SEEK_SET;
	fl->l_start = off;
	fl->l_len = len;
	return __k_fcntl(__darwin_unbox(h), cmd, fl) < 0 ? __darwin_fail() : 0;
}

int __plat_lock_probe(__plat_handle_t h, long long off, long long len, int exclusive, int own_overlap, struct flock *result)
{
	struct dw_flock fl;
	if (lock_op(h, DW_F_GETLK, exclusive ? DW_F_WRLCK : DW_F_RDLCK, off, len, &fl) < 0) return -1;
	(void)own_overlap;
	result->l_type = fl.l_type == DW_F_UNLCK ? F_UNLCK :
	                 fl.l_type == DW_F_WRLCK ? F_WRLCK : F_RDLCK;
	if (result->l_type != F_UNLCK) {
		result->l_whence = SEEK_SET;
		result->l_start = fl.l_start;
		result->l_len = fl.l_len;
		result->l_pid = fl.l_pid;
	}
	return 0;
}

int __plat_lock_set(__plat_handle_t h, long long off, long long len, int exclusive, int wait)
{
	struct dw_flock fl;
	return lock_op(h, wait ? DW_F_SETLKW : DW_F_SETLK, exclusive ? DW_F_WRLCK : DW_F_RDLCK,
	               off, len, &fl);
}

int __plat_lock_clear(__plat_handle_t h, long long off, long long len)
{
	struct dw_flock fl;
	return lock_op(h, DW_F_SETLK, DW_F_UNLCK, off, len, &fl);
}

long long __plat_volume_max_file_size(__plat_handle_t h)
{
	(void)h;
	return LLONG_MAX;
}

int __plat_file_extent(__plat_handle_t h, long long *alloc_size, long long *eof)
{
	struct dw_stat st;
	if (__k_fstat(__darwin_unbox(h), &st) < 0) return __darwin_fail();
	*alloc_size = st.st_blocks * 512;
	*eof = st.st_size;
	return 0;
}

/* Returns 0 or a positive errno, as posix_fallocate() reports. */
int __plat_fallocate(__plat_handle_t h, long long want, long long eof, int grow_alloc)
{
	int fd = __darwin_unbox(h);
	struct dw_fstore fst;
	(void)grow_alloc;
	if (want <= eof) return 0;
	memset(&fst, 0, sizeof fst);
	fst.fst_flags = DW_F_ALLOCATEALL;
	fst.fst_posmode = DW_F_PEOFPOSMODE;
	fst.fst_offset = 0;
	fst.fst_length = want - eof;
	if (__k_fcntl(fd, DW_F_PREALLOCATE, &fst) < 0) {
		int e = __darwin_errno();
		if (e != ENOTSUP && e != EOPNOTSUPP && e != EINVAL) return e;
	}
	if (__k_ftruncate(fd, want) < 0) return __darwin_errno();
	return 0;
}

// NOLINTEND(misc-include-cleaner)
