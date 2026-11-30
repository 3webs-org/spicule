/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin implementation of src/internal/plat_stat.h, mirroring
 * src/stat/linux/plat_stat.c. struct stat and struct statfs are read in
 * Darwin's 64-bit-inode layouts (darwin/abi.h) and converted; device
 * numbers pass through as Darwin encodes them, since spicule exposes no
 * major()/minor() decoding of its own. UTIME_NOW/UTIME_OMIT are
 * translated to Darwin's values.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include "libc.h"
#include "plat_stat.h"
#include "darwin/kern.h"
#include "darwin/abi.h"
#include "darwin/xlate.h"

int __plat_chmod(__plat_handle_t h, mode_t mode)
{
	return __k_fchmod(__darwin_unbox(h), (unsigned short)(mode & 07777)) < 0 ? __darwin_fail() : 0;
}

int __plat_chmodat(int dirfd, const char *path, int flags, mode_t mode)
{
	int rd = __darwin_dirfd(dirfd, path);
	if (rd == -1) return -1;
	return __k_fchmodat(rd, path, (unsigned short)(mode & 07777), __darwin_at_flags(flags)) < 0
	       ? __darwin_fail() : 0;
}

void __plat_umask_apply(mode_t m)
{
	__k_umask((unsigned short)(m & 07777));
}

int __plat_mkdir(int dirfd, const char *path, mode_t mode)
{
	int rd = __darwin_dirfd(dirfd, path);
	if (rd == -1) return -1;
	return __k_mkdirat(rd, path, (unsigned short)(mode & 07777)) < 0 ? __darwin_fail() : 0;
}

int __plat_mknod(int dirfd, const char *path, mode_t mode, dev_t dev)
{
	int rd = __darwin_dirfd(dirfd, path);
	if (rd == -1) return -1;
	return __k_mknodat(rd, path, (unsigned short)mode, (int)dev) < 0 ? __darwin_fail() : 0;
}

static void stat_from_darwin(const struct dw_stat *in, struct stat *st)
	__attribute__((nonnull(1, 2)));
static void stat_from_darwin(const struct dw_stat *in, struct stat *st)
{
	memset(st, 0, sizeof *st);
	st->st_dev = (dev_t)(unsigned)in->st_dev;
	st->st_rdev = (dev_t)(unsigned)in->st_rdev;
	st->st_ino = (ino_t)in->st_ino;
	st->st_mode = (mode_t)in->st_mode;
	st->st_nlink = (nlink_t)in->st_nlink;
	st->st_uid = (uid_t)in->st_uid;
	st->st_gid = (gid_t)in->st_gid;
	/* spicule's documented choice for every backend: a directory's size
	 * is 0 (src/stat/stat.c); POSIX leaves it unspecified. */
	st->st_size = (in->st_mode & DW_S_IFMT) == DW_S_IFDIR ? 0 : (off_t)in->st_size;
	st->st_blksize = (blksize_t)in->st_blksize;
	st->st_blocks = (blkcnt_t)in->st_blocks;
	st->st_atim.tv_sec = (time_t)in->st_atimespec.tv_sec;
	st->st_atim.tv_nsec = in->st_atimespec.tv_nsec;
	st->st_mtim.tv_sec = (time_t)in->st_mtimespec.tv_sec;
	st->st_mtim.tv_nsec = in->st_mtimespec.tv_nsec;
	st->st_ctim.tv_sec = (time_t)in->st_ctimespec.tv_sec;
	st->st_ctim.tv_nsec = in->st_ctimespec.tv_nsec;
}

int __plat_fstat_pipe(unsigned long long ino, struct stat *st)
{
	(void)ino; (void)st;
	errno = ENOSYS;
	return -1;
}

int __plat_fstat(__plat_handle_t h, int type, struct stat *st)
{
	struct dw_stat ds;
	(void)type;
	if (__k_fstat(__darwin_unbox(h), &ds) < 0) return __darwin_fail();
	stat_from_darwin(&ds, st);
	return 0;
}

int __plat_fstatat(int dirfd, const char *path, int flags, struct stat *st)
{
	struct dw_stat ds;
	int rd = __darwin_dirfd(dirfd, path);
	if (rd == -1) return -1;
	if (__k_fstatat(rd, path, &ds, __darwin_at_flags(flags)) < 0) return __darwin_fail();
	stat_from_darwin(&ds, st);
	return 0;
}

static void statvfs_from_darwin(const struct dw_statfs *sf, struct statvfs *buf)
	__attribute__((nonnull(1, 2)));
static void statvfs_from_darwin(const struct dw_statfs *sf, struct statvfs *buf)
{
	memset(buf, 0, sizeof *buf);
	buf->f_bsize = sf->f_bsize;
	buf->f_frsize = sf->f_bsize;
	buf->f_blocks = (fsblkcnt_t)sf->f_blocks;
	buf->f_bfree = (fsblkcnt_t)sf->f_bfree;
	buf->f_bavail = (fsblkcnt_t)sf->f_bavail;
	buf->f_files = (fsfilcnt_t)sf->f_files;
	buf->f_ffree = (fsfilcnt_t)sf->f_ffree;
	buf->f_favail = (fsfilcnt_t)sf->f_ffree;
	buf->f_fsid = (unsigned long)(unsigned)sf->f_fsid[0];
	buf->f_flag = ((sf->f_flags & DW_MNT_RDONLY) ? ST_RDONLY : 0) |
	              ((sf->f_flags & DW_MNT_NOSUID) ? ST_NOSUID : 0);
	buf->f_namemax = 255;
}

int __plat_statvfs(__plat_handle_t h, struct statvfs *buf)
{
	struct dw_statfs sf;
	if (__k_fstatfs(__darwin_unbox(h), &sf) < 0) return __darwin_fail();
	statvfs_from_darwin(&sf, buf);
	return 0;
}

int __plat_statvfs_path(const char *path, struct statvfs *buf)
{
	struct dw_statfs sf;
	if (__k_statfs(path, &sf) < 0) return __darwin_fail();
	statvfs_from_darwin(&sf, buf);
	return 0;
}

/* XNU accepts any tv_nsec and any tv_sec here (measured: futimens() with
 * tv_nsec -1 or tv_sec LLONG_MAX succeeds), so the checks utimensat.html
 * requires are made in the library: [EINVAL] for a tv_nsec outside
 * [0, 1e9) that is not UTIME_NOW/UTIME_OMIT, and [EOVERFLOW] -- the other
 * backends' answer -- for a time APFS's signed 64-bit nanosecond
 * timestamps cannot hold. *bad is set to the errno, or 0. */
#define DW_TIME_SEC_MAX 9223372035LL

static const struct dw_timespec *times_to_darwin(const struct timespec ts[2],
                                                 struct dw_timespec out[2], int *bad)
{
	int i;
	*bad = 0;
	if (!ts) return 0;
	for (i = 0; i < 2; i++) {
		if (ts[i].tv_nsec == UTIME_NOW || ts[i].tv_nsec == UTIME_OMIT) continue;
		if (ts[i].tv_nsec < 0 || ts[i].tv_nsec >= 1000000000L) { *bad = EINVAL; return 0; }
	}
	for (i = 0; i < 2; i++) {
		if (ts[i].tv_nsec == UTIME_NOW || ts[i].tv_nsec == UTIME_OMIT) continue;
		if (ts[i].tv_sec > DW_TIME_SEC_MAX || ts[i].tv_sec < -DW_TIME_SEC_MAX) { *bad = EOVERFLOW; return 0; }
	}
	for (i = 0; i < 2; i++) {
		out[i].tv_sec = ts[i].tv_sec;
		out[i].tv_nsec = ts[i].tv_nsec == UTIME_NOW ? DW_UTIME_NOW
		               : ts[i].tv_nsec == UTIME_OMIT ? DW_UTIME_OMIT
		               : ts[i].tv_nsec;
	}
	return out;
}

int __plat_set_times(__plat_handle_t h, const struct timespec ts[2])
{
	struct dw_timespec dts[2];
	int bad;
	const struct dw_timespec *t = times_to_darwin(ts, dts, &bad);
	if (bad) { errno = bad; return -1; }
	return __k_futimens(__darwin_unbox(h), t) < 0 ? __darwin_fail() : 0;
}

int __plat_set_times_at(int dirfd, const char *path, int flags, const struct timespec ts[2])
{
	struct dw_timespec dts[2];
	int bad, rd = __darwin_dirfd(dirfd, path);
	const struct dw_timespec *t;
	if (rd == -1) return -1;
	t = times_to_darwin(ts, dts, &bad);
	if (bad) {
		/* A path that cannot be resolved is reported as such first, as
		 * the kernel would have before looking at the times. */
		struct dw_stat st;
		if (__k_fstatat(rd, path, &st, __darwin_at_flags(flags)) < 0) return __darwin_fail();
		errno = bad;
		return -1;
	}
	return __k_utimensat(rd, path, t, __darwin_at_flags(flags)) < 0 ? __darwin_fail() : 0;
}

// NOLINTEND(misc-include-cleaner)
