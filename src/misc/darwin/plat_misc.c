/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin implementation of src/internal/plat_misc.h, mirroring
 * src/misc/linux/plat_misc.c. Darwin has no pidfd, so a process handle
 * here is the pid itself, as in src/process/darwin/plat_process.c.
 * rlimit resource numbers and RLIM_INFINITY are translated; uname comes
 * from the kern.* and hw.machine sysctls, Darwin having no uname system
 * call; and since XNU offers user processes no POSIX scheduling policy
 * other than SCHED_OTHER, the sched_* hooks report that one policy and
 * refuse to switch to another.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <errno.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/utsname.h>
#include <sched.h>
#include <time.h>
#include "libc.h"
#include "plat_misc.h"
#include "unsafe_pointer.h"
#include "darwin/kern.h"
#include "darwin/abi.h"

#define DW_PRIO_PROCESS 0
#define DW_RLIM_INFINITY 0x7fffffffffffffffULL
#define DW_RLIMIT_CPU 0
#define DW_RLIMIT_DATA 2
#define DW_RLIMIT_STACK 3
#define DW_RLIMIT_CORE 4
#define DW_RLIMIT_AS 5
#define DW_RLIMIT_MEMLOCK 6
#define DW_RLIMIT_NPROC 7

static pid_t unbox_pid(__plat_handle_t h)
{
	intptr_t encoded_pid = (intptr_t)h;
	return (pid_t)encoded_pid;
}

void __plat_yield(void)
{
	__k_swtch_pri(0);
}

static int open_process(pid_t pid, int checked, __plat_handle_t *out) __attribute__((nonnull(3)));
static int open_process(pid_t pid, int checked, __plat_handle_t *out)
{
	if (__k_kill((int)pid, 0) < 0) {
		int e = __darwin_errno();
		if (checked && e == EPERM) {
			errno = EPERM;
			return -1;
		}
		if (e != EPERM) {
			errno = ESRCH;
			return -1;
		}
	}
	*out = unsafe_assume_valid_pointer((__plat_handle_t)(intptr_t)pid);
	return 0;
}

int __plat_process_open_checked(pid_t pid, __plat_handle_t *out)
{
	return open_process(pid, 1, out);
}

int __plat_process_open(pid_t pid, __plat_handle_t *out)
{
	return open_process(pid, 0, out);
}

/* The handle is the pid itself: nothing to release. */
void __plat_process_open_release(__plat_handle_t h)
{
	(void)h;
}

int __plat_process_alive(__plat_handle_t h)
{
	if (__k_kill((int)unbox_pid(h), 0) == 0 || __darwin_errno() == EPERM) return 1;
	errno = ESRCH;
	return 0;
}

int __plat_process_times_self(unsigned long long *user100ns, unsigned long long *kernel100ns)
{
	struct { struct dw_timeval utime, stime; long rest[14]; } ru;
	if (__k_getrusage(0, &ru) < 0) return __darwin_fail();
	*user100ns = (unsigned long long)ru.utime.tv_sec * 10000000ULL + (unsigned long long)ru.utime.tv_usec * 10ULL;
	*kernel100ns = (unsigned long long)ru.stime.tv_sec * 10000000ULL + (unsigned long long)ru.stime.tv_usec * 10ULL;
	return 0;
}

/* getpriority() returns the nice value itself, and -1 is a valid one, so
 * failure is told apart by the error slot. */
static int get_nice(pid_t pid, int *nice_out) __attribute__((nonnull(2)));
static int get_nice(pid_t pid, int *nice_out)
{
	int r;
	*__k_error() = 0;
	r = __k_getpriority(DW_PRIO_PROCESS, (unsigned)pid);
	if (r == -1 && *__k_error()) return __darwin_fail();
	*nice_out = r;
	return 0;
}

int __plat_priority_get(__plat_handle_t h, int *nice_out)
{
	return get_nice(unbox_pid(h), nice_out);
}

int __plat_priority_set(__plat_handle_t h, int foreground, int nice_value)
{
	(void)foreground;
	return __k_setpriority(DW_PRIO_PROCESS, (unsigned)unbox_pid(h), nice_value) < 0 ? __darwin_fail() : 0;
}

int __plat_priority_set_self(int foreground, int nice_value)
{
	(void)foreground;
	return __k_setpriority(DW_PRIO_PROCESS, 0, nice_value) < 0 ? __darwin_fail() : 0;
}

int __plat_write_start_offset(__plat_handle_t h, int append, long long *out)
{
	long long off = __k_lseek(__darwin_unbox(h), 0, append ? DW_SEEK_END : DW_SEEK_CUR);
	if (off < 0) return -1;
	*out = off;
	return 0;
}

static void apply_one(int dwresource, rlim_t cur)
{
	unsigned long long lim[2];
	lim[0] = lim[1] = cur == RLIM_INFINITY || cur > DW_RLIM_INFINITY ? DW_RLIM_INFINITY : cur;
	__k_setrlimit(dwresource, lim);
}

void __plat_job_apply_limits(rlim_t nproc_cur, rlim_t cpu_cur, rlim_t as_cur, rlim_t data_cur)
{
	if (nproc_cur != RLIM_INFINITY) apply_one(DW_RLIMIT_NPROC, nproc_cur);
	if (cpu_cur != RLIM_INFINITY) apply_one(DW_RLIMIT_CPU, cpu_cur);
	if (as_cur != RLIM_INFINITY) apply_one(DW_RLIMIT_AS, as_cur);
	if (data_cur != RLIM_INFINITY) apply_one(DW_RLIMIT_DATA, data_cur);
}

/* Darwin has no separate RSS limit: RLIMIT_RSS is RLIMIT_AS there, which
 * __plat_job_apply_limits() already governs, so rss_cur is not applied a
 * second time over it. */
void __plat_rlimit_apply_extra(rlim_t stack_cur, rlim_t core_cur, rlim_t rss_cur, rlim_t memlock_cur)
{
	(void)rss_cur;
	if (stack_cur != RLIM_INFINITY) apply_one(DW_RLIMIT_STACK, stack_cur);
	if (core_cur != RLIM_INFINITY) apply_one(DW_RLIMIT_CORE, core_cur);
	if (memlock_cur != RLIM_INFINITY) apply_one(DW_RLIMIT_MEMLOCK, memlock_cur);
}

static int check_pid(pid_t pid)
{
	if (pid < 0) { errno = EINVAL; return -1; }
	if (pid && __k_kill((int)pid, 0) < 0 && __darwin_errno() != EPERM) { errno = ESRCH; return -1; }
	return 0;
}

int __plat_sched_setscheduler(pid_t pid, int policy, const struct sched_param *param)
{
	if (check_pid(pid) < 0) return -1;
	if (policy != SCHED_OTHER || param->sched_priority != 0) { errno = EPERM; return -1; }
	return 0;
}

int __plat_sched_getscheduler(pid_t pid)
{
	if (check_pid(pid) < 0) return -1;
	return SCHED_OTHER;
}

int __plat_sched_setparam(pid_t pid, const struct sched_param *param)
{
	if (check_pid(pid) < 0) return -1;
	if (param->sched_priority != 0) { errno = EINVAL; return -1; }
	return 0;
}

int __plat_sched_getparam(pid_t pid, struct sched_param *param)
{
	if (check_pid(pid) < 0) return -1;
	memset(param, 0, sizeof *param);
	return 0;
}

/* XNU's default timeshare quantum is 10 ms. */
int __plat_sched_rr_get_interval(pid_t pid, struct timespec *interval)
{
	if (check_pid(pid) < 0) return -1;
	interval->tv_sec = 0;
	interval->tv_nsec = 10000000L;
	return 0;
}

static int sysctl_string(const char *name, char *dst, size_t dstsz)
	__attribute__((nonnull(1, 2)));
static int sysctl_string(const char *name, char *dst, size_t dstsz)
{
	size_t len = dstsz - 1;
	if (__darwin_sysctlbyname(name, dst, &len) < 0) return -1;
	dst[len < dstsz ? len : dstsz - 1] = 0;
	return 0;
}

int __plat_uname(struct utsname *u)
{
	memset(u, 0, sizeof *u);
	if (sysctl_string("kern.ostype", u->sysname, sizeof u->sysname) < 0 ||
	    sysctl_string("kern.osrelease", u->release, sizeof u->release) < 0 ||
	    sysctl_string("kern.version", u->version, sizeof u->version) < 0 ||
	    sysctl_string("hw.machine", u->machine, sizeof u->machine) < 0)
		return -1;
	if (sysctl_string("kern.hostname", u->nodename, sizeof u->nodename) < 0)
		memcpy(u->nodename, "localhost", sizeof "localhost");
	return 0;
}

// NOLINTEND(misc-include-cleaner)
