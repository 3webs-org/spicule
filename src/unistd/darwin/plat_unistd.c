/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin implementation of src/internal/plat_unistd.h, mirroring
 * src/unistd/linux/plat_unistd.c over libsystem_kernel (darwin/kern.h).
 * Where Linux has a direct system call and Darwin does not, the Darwin
 * equivalent is noted at the function.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>
#include "libc.h"
#include "plat_unistd.h"
#include "plat_time.h"
#include "unsafe_pointer.h"
#include "darwin/kern.h"
#include "darwin/abi.h"
#include "darwin/xlate.h"

/* syscall(2) on Darwin means Darwin's own numbering, as it does for any
 * other program on the system; it goes through libsystem_kernel's
 * syscall(), whose own argument list is variadic. */
long syscall(long number, ...)
{
	va_list ap;
	long a1, a2, a3, a4, a5, a6;
	int ret;
	va_start(ap, number);
	a1 = va_arg(ap, long);
	a2 = va_arg(ap, long);
	a3 = va_arg(ap, long);
	a4 = va_arg(ap, long);
	a5 = va_arg(ap, long);
	a6 = va_arg(ap, long);
	va_end(ap);
	ret = __k_syscall((int)number, a1, a2, a3, a4, a5, a6);
	return ret < 0 ? __darwin_fail() : ret;
}

/* Darwin has no per-filesystem sync; sync(2) flushes every filesystem,
 * which includes the one fd is on. */
int syncfs(int fd)
{
	if (!__fd_get(fd)) return -1;
	__k_sync();
	return 0;
}

int acct(const char *filename)
{
	return __k_acct(filename) < 0 ? __darwin_fail() : 0;
}

long long __plat_time_now(void)
{
	long long nt;
	__plat_realtime_get(&nt);
	return nt;
}

/* alarm() is the kernel's ITIMER_REAL: the kernel raises a real SIGALRM
 * at the due time, which reaches the library through the same real-signal
 * path as a kill() from another process (src/signal/darwin/plat_signal.c)
 * and so honours the emulated mask, the handler, or the default action.
 * `deliver` is the NT backend's APC route and is not needed here. A
 * forked child starts with no itimer, as fork() requires. */
#define DW_ITIMER_REAL 0

static int set_real_timer(long long ticks)
{
	struct dw_timeval it[2];
	long long us = ticks > 0 ? (ticks + 9) / 10 : 0;
	if (ticks > 0 && us == 0) us = 1;
	it[0].tv_sec = 0;
	it[0].tv_usec = 0;
	it[1].tv_sec = us / 1000000LL;
	it[1].tv_usec = (int)(us % 1000000LL);
	return __k_setitimer(DW_ITIMER_REAL, it, 0) < 0 ? __darwin_fail() : 0;
}

int __plat_alarm_arm(long long due, unsigned long seq, __plat_alarm_fn deliver)
{
	long long left = due - __plat_time_now();
	(void)seq; (void)deliver;
	return set_real_timer(left > 0 ? left : 1);
}

void __plat_alarm_cancel(void)
{
	set_real_timer(0);
}

void __plat_alarm_reset_after_fork(void)
{
}

pid_t __plat_getpid(void)
{
	return (pid_t)__k_getpid();
}

pid_t __plat_gettid(void)
{
	return (pid_t)__k_thread_selfid();
}

pid_t __plat_getppid(void)
{
	return (pid_t)__k_getppid();
}

int __plat_ftruncate(__plat_handle_t h, off_t len)
{
	return __k_ftruncate(__darwin_unbox(h), len) < 0 ? __darwin_fail() : 0;
}

int __plat_fsync(__plat_handle_t h)
{
	return __k_fsync(__darwin_unbox(h)) < 0 ? __darwin_fail() : 0;
}

/* pipe2() reached libsystem_kernel only recently; without it, pipe() and
 * FD_CLOEXEC on both ends. */
int __plat_pipe(__plat_handle_t *rp, __plat_handle_t *wp, int inheritable,
                unsigned long long *ino)
{
	if (ino) *ino = 0;
	int fds[2] = {-1, -1};
	if (__k_pipe2(fds, inheritable ? 0 : DW_O_CLOEXEC) < 0) {
		if (__darwin_errno() != ENOSYS || __k_pipe(fds) < 0) return __darwin_fail();
		if (!inheritable) {
			__k_fcntl(fds[0], DW_F_SETFD, DW_FD_CLOEXEC);
			__k_fcntl(fds[1], DW_F_SETFD, DW_FD_CLOEXEC);
		}
	}
	*rp = __darwin_box(fds[0]);
	*wp = __darwin_box(fds[1]);
	return 0;
}

long __plat_nprocessors(void)
{
	int n = 0;
	size_t len = sizeof n;
	if (__darwin_sysctlbyname("hw.activecpu", &n, &len) < 0 || n <= 0) return 1;
	return n;
}

long __plat_phys_pages(void)
{
	unsigned long long bytes = 0;
	size_t len = sizeof bytes;
	if (__darwin_sysctlbyname("hw.memsize", &bytes, &len) < 0) return -1;
	return (long)(bytes / (unsigned long long)sysconf(_SC_PAGESIZE));
}

/* XNU refuses unlink() of a directory with EPERM, which POSIX permits;
 * spicule's other backends report EISDIR, the more specific answer, and
 * so does this one. */
int __plat_unlink(int dirfd, const char *path, int isdir)
{
	struct dw_stat st;
	int rd = __darwin_dirfd(dirfd, path), e;
	if (rd == -1) return -1;
	if (__k_unlinkat(rd, path, isdir ? DW_AT_REMOVEDIR : 0) == 0) return 0;
	e = __darwin_errno();
	if (!isdir && e == EPERM && __k_fstatat(rd, path, &st, DW_AT_SYMLINK_NOFOLLOW) == 0 &&
	    (st.st_mode & DW_S_IFMT) == DW_S_IFDIR)
		e = EISDIR;
	errno = e;
	return -1;
}

/* Darwin has no getcwd system call: Libc opens "." and asks for its path
 * with F_GETPATH, and so does this. */
ssize_t __plat_getcwd(char *buf, size_t bufsz)
{
	char path[DW_MAXPATHLEN];
	size_t n;
	int fd = __k_open(".", DW_O_RDONLY | DW_O_DIRECTORY | DW_O_CLOEXEC);
	if (fd < 0) return __darwin_fail();
	if (__k_fcntl(fd, DW_F_GETPATH, path) < 0) {
		int e = __darwin_errno();
		__k_close(fd);
		errno = e;
		return -1;
	}
	__k_close(fd);
	n = strnlen(path, sizeof path);
	if (n + 1 > bufsz) { errno = ERANGE; return -1; }
	memcpy(buf, path, n + 1);
	return (ssize_t)n;
}

void __plat_hostname(char *buf, size_t bufsz)
{
	char name[256];
	size_t len = sizeof name - 1;
	const char *h = "localhost";
	size_t n;
	if (!bufsz) return;
	if (__darwin_sysctlbyname("kern.hostname", name, &len) == 0) {
		name[len < sizeof name ? len : sizeof name - 1] = 0;
		if (name[0]) h = name;
	}
	n = strlen(h);
	if (n >= bufsz) n = bufsz - 1;
	memcpy(buf, h, n);
	buf[n] = 0;
}

int __plat_chdir(const char *path, int *vfsout)
{
	if (__k_chdir(path) < 0) return __darwin_fail();
	*vfsout = __VFS_NONE;
	return 0;
}

int __plat_link(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, int followsym)
{
	int rold = __darwin_dirfd(olddirfd, oldpath), rnew;
	if (rold == -1) return -1;
	rnew = __darwin_dirfd(newdirfd, newpath);
	if (rnew == -1) return -1;
	return __k_linkat(rold, oldpath, rnew, newpath, followsym ? DW_AT_SYMLINK_FOLLOW : 0) < 0
	       ? __darwin_fail() : 0;
}

ssize_t __plat_readlink(int dirfd, const char *path, char *buf, size_t bufsz)
{
	int rd = __darwin_dirfd(dirfd, path);
	ssize_t n;
	if (rd == -1) return -1;
	n = __k_readlinkat(rd, path, buf, bufsz);
	return n < 0 ? __darwin_fail() : n;
}

int __plat_symlink(const char *target, int newdirfd, const char *linkpath)
{
	int rd = __darwin_dirfd(newdirfd, linkpath);
	if (rd == -1) return -1;
	return __k_symlinkat(target, rd, linkpath) < 0 ? __darwin_fail() : 0;
}

uid_t __plat_detect_uid(void)
{
	return (uid_t)__k_getuid();
}

gid_t __plat_detect_gid(void)
{
	return (gid_t)__k_getgid();
}

pid_t getpgid(pid_t pid)
{
	int group = __k_getpgid((int)pid);
	return group < 0 ? (pid_t)__darwin_fail() : (pid_t)group;
}

pid_t getpgrp(void)
{
	return getpgid(0);
}

int setpgid(pid_t pid, pid_t group) // NOLINT(bugprone-easily-swappable-parameters) -- positional C interface; parameter names distinguish semantic roles
{
	return __k_setpgid((int)pid, (int)group) < 0 ? __darwin_fail() : 0;
}

pid_t getsid(pid_t pid)
{
	int session = __k_getsid((int)pid);
	return session < 0 ? (pid_t)__darwin_fail() : (pid_t)session;
}

pid_t setsid(void)
{
	int session = __k_setsid();
	return session < 0 ? (pid_t)__darwin_fail() : (pid_t)session;
}

pid_t setpgrp(void)
{
	if (__k_getsid(0) != __k_getpid()) __k_setpgid(0, 0);
	return getpgrp();
}

int __plat_process_exists(pid_t pid)
{
	if (__k_kill((int)pid, 0) == 0) return 1;
	return __darwin_errno() == EPERM;
}

int __plat_chown(int dirfd, const char *path, uid_t uid, gid_t gid, int flags)
{
	int rd = __darwin_dirfd(dirfd, path);
	if (rd == -1) return -1;
	return __k_fchownat(rd, path, (unsigned)uid, (unsigned)gid, __darwin_at_flags(flags)) < 0
	       ? __darwin_fail() : 0;
}

int __plat_fchown(__plat_handle_t h, uid_t uid, gid_t gid)
{
	return __k_fchown(__darwin_unbox(h), (unsigned)uid, (unsigned)gid) < 0 ? __darwin_fail() : 0;
}

/* getentropy(2) returns at most 256 bytes per call. */
int __plat_getentropy(void *buf, size_t buflen)
{
	unsigned char *p = buf;
	while (buflen) {
		size_t n = buflen > 256 ? 256 : buflen;
		if (__k_getentropy(p, n) < 0) return __darwin_fail();
		p += n;
		buflen -= n;
	}
	return 0;
}

// NOLINTEND(misc-include-cleaner)
