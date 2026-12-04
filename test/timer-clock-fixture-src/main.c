/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <time.h>

static struct timespec realtime = {1000, 0};
static struct timespec monotonic = {50, 0};
static int fail_monotonic;

/* Only timer.c reads these clocks. The rest of the process, including
 * the CRT and signal backend, uses the actual platform clock. */
int timer_fixture_clock_gettime(clockid_t clock, struct timespec *value)
{
	switch (clock) {
	case CLOCK_REALTIME:
		*value = realtime;
		return 0;
	case CLOCK_MONOTONIC:
		if (!fail_monotonic) {
			*value = monotonic;
			return 0;
		}
		errno = EIO;
		return -1;
	default:
		errno = EINVAL;
		return -1;
	}
}

static int same_time(struct timespec value, time_t seconds, long nanos)
{
	return value.tv_sec == seconds && value.tv_nsec == nanos;
}

#define CHECK(condition) do { \
	if (!(condition)) { \
		fprintf(stderr, "timer clock fixture, line %d: %s\n", __LINE__, #condition); \
		return 1; \
	} \
} while (0)

int main(void)
{
	struct sigevent event = {0};
	struct itimerspec relative = { {5, 0}, {2, 0} };
	struct itimerspec absolute = { {0, 0}, {1020, 0} };
	struct itimerspec value;
	timer_t timer;

	event.sigev_notify = SIGEV_NONE;
	CHECK(timer_create(CLOCK_REALTIME, &event, &timer) == 0);
	CHECK(timer_settime(timer, 0, &relative, NULL) == 0);

	/* A coarse wall clock has crossed the deadline one tick before the
	 * high-resolution elapsed clock. There is still 0.4 ms remaining. */
	realtime.tv_sec += 2;
	monotonic.tv_sec += 1;
	monotonic.tv_nsec = 999600000;
	CHECK(timer_gettime(timer, &value) == 0);
	CHECK(same_time(value.it_value, 0, 400000));
	CHECK(same_time(value.it_interval, 5, 0));
	realtime.tv_sec -= 200;
	CHECK(timer_gettime(timer, &value) == 0);
	CHECK(same_time(value.it_value, 0, 400000));

	/* Rearming from relative to absolute returns the previous relative
	 * remaining time in old_value, then observes wall-clock adjustments. */
	realtime.tv_sec = 1010;
	CHECK(timer_settime(timer, TIMER_ABSTIME, &absolute, &value) == 0);
	CHECK(same_time(value.it_value, 0, 400000));
	realtime.tv_sec = 1009;
	monotonic.tv_sec = 400;
	monotonic.tv_nsec = 0;
	CHECK(timer_gettime(timer, &value) == 0);
	CHECK(same_time(value.it_value, 11, 0));

	/* Failure while sampling the new clock leaves both the old deadline
	 * and its clock intact. */
	fail_monotonic = 1;
	CHECK(timer_settime(timer, 0, &relative, NULL) == -1);
	CHECK(errno == EIO);
	CHECK(timer_gettime(timer, &value) == 0);
	CHECK(same_time(value.it_value, 11, 0));
	fail_monotonic = 0;

	realtime.tv_sec = 1021;
	CHECK(timer_gettime(timer, &value) == 0);
	CHECK(same_time(value.it_value, 0, 0));
	CHECK(timer_settime(timer, 0, &relative, NULL) == 0);
	realtime.tv_sec = 3000;
	monotonic.tv_sec++;
	CHECK(timer_gettime(timer, &value) == 0);
	CHECK(same_time(value.it_value, 1, 0));
	CHECK(timer_delete(timer) == 0);
	puts("relative and absolute POSIX timer clocks passed");
	return 0;
}
