/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin implementation of src/internal/plat_time.h, plus the backend's
 * sleep primitive.
 *
 * clock_gettime() is a libsystem_c function, so the clocks come from the
 * libsystem_kernel calls it is built on: mach_get_times() for the wall
 * clock and mach_continuous_time() (CLOCK_MONOTONIC on Darwin counts
 * across sleep) scaled by mach_timebase_info(). Sleeping is
 * __semwait_signal() on a private Mach semaphore nobody signals, which is
 * how Libc's nanosleep() sleeps: it times out normally and returns EINTR
 * when a signal handler runs.
 *
 * Unlike the Linux backend, the POSIX timer manager is implemented: a
 * spicule thread runs timer.c's loop and waits on an auto-reset wake
 * object (a semaphore capped at one).
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <errno.h>
#include <stdint.h>
#include <sys/time.h>
#include "libc.h"
#include "plat_time.h"
#include "plat_thread.h"
#include "darwin/kern.h"
#include "darwin/abi.h"

#define DW_RUSAGE_SELF 0
#define DW_SYNC_POLICY_FIFO 0

void __plat_realtime_get(long long *nt_ticks)
{
	uint64_t abs_time, cont;
	struct dw_timespec ts = {0, 0};
	__k_mach_get_times(&abs_time, &cont, &ts);
	__unix_to_ticks((time_t)ts.tv_sec, ts.tv_nsec, nt_ticks);
}

int __plat_realtime_set(long long nt_ticks)
{
	struct dw_timeval tv;
	tv.tv_sec = (long long)__ticks_to_unix_sec(nt_ticks);
	tv.tv_usec = (int)(__ticks_to_unix_nsec(nt_ticks) / 1000);
	return __k_settimeofday(&tv, 0) < 0 ? __darwin_fail() : 0;
}

static unsigned timebase[2];

static long long continuous_ns(void)
{
	uint64_t t = __k_mach_continuous_time();
	unsigned numer, denom;
	if (!__atomic_load_n(&timebase[1], __ATOMIC_ACQUIRE)) {
		unsigned tb[2] = {1, 1};
		__k_mach_timebase_info(tb);
		__atomic_store_n(&timebase[0], tb[0], __ATOMIC_RELAXED);
		__atomic_store_n(&timebase[1], tb[1] ? tb[1] : 1, __ATOMIC_RELEASE);
	}
	numer = __atomic_load_n(&timebase[0], __ATOMIC_RELAXED);
	denom = __atomic_load_n(&timebase[1], __ATOMIC_ACQUIRE);
	return (long long)((t / denom) * numer + (t % denom) * numer / denom);
}

int __plat_perfcounter_get(long long *count, long long *freq)
{
	*count = continuous_ns();
	*freq = 1000000000LL;
	return 0;
}

int __plat_process_cpu_ticks(long long *kernel, long long *user)
{
	struct { struct dw_timeval utime, stime; long rest[14]; } ru;
	if (__k_getrusage(DW_RUSAGE_SELF, &ru) < 0) return __darwin_fail();
	*user = ((long long)ru.utime.tv_sec * 1000000LL + ru.utime.tv_usec) * 10;
	*kernel = ((long long)ru.stime.tv_sec * 1000000LL + ru.stime.tv_usec) * 10;
	return 0;
}

/* The semaphore is a Mach port, which a forked child does not inherit, so
 * it is remembered together with the pid that created it. */
static __dw_mach_port_t sleep_sem;
static int sleep_sem_pid;

int __darwin_sleep_ns(long long ns)
{
	__dw_mach_port_t sem = __atomic_load_n(&sleep_sem, __ATOMIC_ACQUIRE);
	int pid = __k_getpid();
	if (ns <= 0) return 0;
	if (sem && __atomic_load_n(&sleep_sem_pid, __ATOMIC_ACQUIRE) != pid) {
		__atomic_store_n(&sleep_sem, 0, __ATOMIC_RELEASE);
		sem = 0;
	}
	if (!sem) {
		__dw_mach_port_t fresh = 0, none = 0;
		if (__k_semaphore_create(mach_task_self_, &fresh, DW_SYNC_POLICY_FIFO, 0) != 0)
			return -EAGAIN;
		if (!__atomic_compare_exchange_n(&sleep_sem, &none, fresh, 0,
		                                 __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
			__k_mach_port_deallocate(mach_task_self_, fresh);
		else
			__atomic_store_n(&sleep_sem_pid, pid, __ATOMIC_RELEASE);
		sem = __atomic_load_n(&sleep_sem, __ATOMIC_ACQUIRE);
	}
	if (__k_semwait_signal(sem, 0, 1, 1, ns / 1000000000LL, (int)(ns % 1000000000LL)) < 0) {
		int e = __darwin_errno();
		return e == ETIMEDOUT ? 0 : -e;
	}
	return 0;
}

static void (*manager_loop_fn)(void);

static unsigned manager_trampoline(void *unused)
{
	(void)unused;
	manager_loop_fn();
	return 0;
}

int __plat_timer_manager_start(void (*loop)(void), __plat_handle_t *wake_out)
{
	__plat_handle_t wake, thread;
	if (__plat_semaphore_create(0, 1, 0, &wake) < 0) { errno = EAGAIN; return -1; }
	manager_loop_fn = loop;
	if (__plat_thread_spawn(manager_trampoline, 0, 0, 0, &thread) < 0) {
		__plat_sync_close(wake);
		errno = EAGAIN;
		return -1;
	}
	__plat_thread_close(thread);
	*wake_out = wake;
	return 0;
}

void __plat_timer_wake(__plat_handle_t wake)
{
	int saved = errno;
	__plat_semaphore_post(wake);
	errno = saved;
}

void __plat_timer_manager_wait(__plat_handle_t wake, long long ticks, int has_deadline)
{
	__plat_wait_one(wake, 0, has_deadline, ticks);
}

int adjtime(const struct timeval *delta, struct timeval *olddelta)
{
	struct dw_timeval in, out = {0, 0};
	if (delta) {
		in.tv_sec = delta->tv_sec;
		in.tv_usec = (int)delta->tv_usec;
	}
	if (__k_adjtime(delta ? &in : 0, &out) < 0) return __darwin_fail();
	if (olddelta) {
		olddelta->tv_sec = (time_t)out.tv_sec;
		olddelta->tv_usec = (suseconds_t)out.tv_usec;
	}
	return 0;
}

int __darwin_sysctl(int *mib, unsigned n, void *old, size_t *oldlen)
{
	return __k_sysctl_raw(mib, n, old, oldlen, 0, 0) < 0 ? __darwin_fail() : 0;
}

int __darwin_sysctlbyname(const char *name, void *old, size_t *oldlen)
{
	size_t len = 0;
	while (name[len]) len++;
	return __k_sysctlbyname_raw(name, len, old, oldlen, 0, 0) < 0 ? __darwin_fail() : 0;
}

// NOLINTEND(misc-include-cleaner)
