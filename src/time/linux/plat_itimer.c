/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

/* Linux's interval timers use native longs, including on i386, while
 * the public time types retain their 64-bit range. */
#include <sys/time.h>
#include <signal.h>
#include <unistd.h>
#include <limits.h>
#include <errno.h>
#include "libc.h"

#if defined(__aarch64__) || (defined(__riscv) && __riscv_xlen == 64)
#define SYS_getitimer 102
#define SYS_setitimer 103
#elif defined(__x86_64__)
#define SYS_getitimer 36
#define SYS_setitimer 38
#elif defined(__i386__)
#define SYS_getitimer 105
#define SYS_setitimer 104
#endif

struct linux_itimerval {
	long interval_seconds;
	long interval_microseconds;
	long value_seconds;
	long value_microseconds;
};

static void copy_timer_value(struct itimerval *value,
                             const struct linux_itimerval *kernel)
    __attribute__((nonnull(1, 2)));
static void copy_timer_value(struct itimerval *value,
                             const struct linux_itimerval *kernel)
{
	value->it_interval.tv_sec = kernel->interval_seconds;
	value->it_interval.tv_usec = kernel->interval_microseconds;
	value->it_value.tv_sec = kernel->value_seconds;
	value->it_value.tv_usec = kernel->value_microseconds;
}

int getitimer(int which, struct itimerval *value)
{
	struct linux_itimerval kernel = {0};

	if (which < ITIMER_REAL || which > ITIMER_PROF) { errno = EINVAL; return -1; }
	if (!value) { errno = EFAULT; return -1; }
	if (syscall(SYS_getitimer, (long)which, (long)&kernel, 0L, 0L, 0L, 0L) < 0)
		return -1;
	copy_timer_value(value, &kernel);
	return 0;
}

int setitimer(int which, const struct itimerval *restrict value,
              struct itimerval *restrict old)
{
	static const int signals[] = { SIGALRM, SIGVTALRM, SIGPROF };
	struct linux_itimerval kernel, previous = {0};

	if (which < ITIMER_REAL || which > ITIMER_PROF) { errno = EINVAL; return -1; }
	if (!value) { errno = EFAULT; return -1; }
	if (value->it_interval.tv_sec < 0 || value->it_value.tv_sec < 0 ||
	    value->it_interval.tv_usec < 0 || value->it_interval.tv_usec >= 1000000 ||
	    value->it_value.tv_usec < 0 || value->it_value.tv_usec >= 1000000) {
		errno = EINVAL;
		return -1;
	}
	if (value->it_interval.tv_sec > LONG_MAX || value->it_value.tv_sec > LONG_MAX) {
		errno = EOVERFLOW;
		return -1;
	}

	kernel.interval_seconds = (long)value->it_interval.tv_sec;
	kernel.interval_microseconds = (long)value->it_interval.tv_usec;
	kernel.value_seconds = (long)value->it_value.tv_sec;
	kernel.value_microseconds = (long)value->it_value.tv_usec;
	if (kernel.value_seconds || kernel.value_microseconds)
		__sig_sync_timer_delivery(signals[which]);
	if (syscall(SYS_setitimer, (long)which, (long)&kernel, (long)(old ? &previous : NULL),
	            0L, 0L, 0L) < 0) return -1;
	if (old) copy_timer_value(old, &previous);
	return 0;
}
