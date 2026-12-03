/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

/* Use the kernel's interval timers. It accounts for user-only CPU time
 * separately and drops timers in the child of fork(). */
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <sys/time.h>
#include <unistd.h>
#include "libc.h"
#include "darwin/abi.h"
#include "darwin/kern.h"
#include "darwin/xlate.h"

static void copy_timer_value(struct itimerval *value, const struct dw_itimerval *kernel)
    __attribute__((nonnull(1, 2)));
static void copy_timer_value(struct itimerval *value, const struct dw_itimerval *kernel)
{
	value->it_interval.tv_sec = kernel->it_interval.tv_sec;
	value->it_interval.tv_usec = kernel->it_interval.tv_usec;
	value->it_value.tv_sec = kernel->it_value.tv_sec;
	value->it_value.tv_usec = kernel->it_value.tv_usec;
}

int getitimer(int which, struct itimerval *value)
{
	struct dw_itimerval kernel = {0};

	if (which < ITIMER_REAL || which > ITIMER_PROF) { errno = EINVAL; return -1; }
	if (!value) { errno = EFAULT; return -1; }
	if (__k_getitimer(which, &kernel) < 0) return __darwin_fail();
	copy_timer_value(value, &kernel);
	return 0;
}

int setitimer(int which, const struct itimerval *restrict value,
              struct itimerval *restrict old)
{
	static const int signals[] = { SIGALRM, SIGVTALRM, SIGPROF };
	struct dw_itimerval kernel = {0}, previous = {0};

	if (which < ITIMER_REAL || which > ITIMER_PROF) { errno = EINVAL; return -1; }
	if (!value) { errno = EFAULT; return -1; }
	if (value->it_interval.tv_sec < 0 || value->it_value.tv_sec < 0 ||
	    value->it_interval.tv_usec < 0 || value->it_interval.tv_usec >= 1000000 ||
	    value->it_value.tv_usec < 0 || value->it_value.tv_usec >= 1000000) {
		errno = EINVAL;
		return -1;
	}

	kernel.it_interval.tv_sec = value->it_interval.tv_sec;
	kernel.it_interval.tv_usec = (int)value->it_interval.tv_usec;
	kernel.it_value.tv_sec = value->it_value.tv_sec;
	kernel.it_value.tv_usec = (int)value->it_value.tv_usec;
	if (kernel.it_value.tv_sec || kernel.it_value.tv_usec)
		__sig_sync_timer_delivery(signals[which]);
	if (__k_setitimer(which, &kernel, old ? &previous : 0) < 0) return __darwin_fail();
	if (old) copy_timer_value(old, &previous);
	return 0;
}

unsigned alarm(unsigned seconds)
{
	struct itimerval value = {0}, previous;

	value.it_value.tv_sec = seconds;
	if (setitimer(ITIMER_REAL, &value, &previous) < 0) return 0;
	if (previous.it_value.tv_sec >= UINT_MAX) return UINT_MAX;
	return (unsigned)(previous.it_value.tv_sec + (previous.it_value.tv_usec != 0));
}
