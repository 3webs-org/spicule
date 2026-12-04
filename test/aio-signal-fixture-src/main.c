/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include <aio.h>
#include <errno.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include "libc.h"
#include "plat_fd.h"
#include "plat_thread.h"
#include "plat_time.h"

struct wait_case {
	struct aiocb request;
	sem_t checkpoint;
	sem_t release;
	int local_signal;
	int waiting;
	int result;
	int error;
	int handled;
	int wall_step;
	long elapsed_ns;
	long long wait_ticks[2];
};
static __thread struct wait_case *active;
static __thread volatile sig_atomic_t signal_count;

static void caught(int sig)
{
	(void)sig;
	signal_count++;
}

/* Model an elapsed clock that advances slowly while realtime steps by
 * an hour at the first wait retry. Real process clocks are untouched. */
int __fixture_clock_gettime(clockid_t id, struct timespec *value)
{
	if (!active || !active->wall_step) return clock_gettime(id, value);
	value->tv_sec = id == CLOCK_MONOTONIC ? 42 :
	                100000 + (active->waiting ? active->wall_step : 0);
	value->tv_nsec = active->elapsed_ns;
	return 0;
}

long long __original_query_system_time(void);

long long __plat_query_system_time(void)
{
	struct timespec now;

	if (!active || !active->wall_step) return __original_query_system_time();
	if (__fixture_clock_gettime(CLOCK_REALTIME, &now) < 0) _exit(101);
	return (long long)now.tv_sec * __TICKS_PER_SEC + now.tv_nsec / 100;
}

int __original_wait_any(__plat_handle_t *, unsigned, int, int, long long);

int __plat_wait_any(__plat_handle_t *handles, unsigned count, int alertable,
                   int has_timeout, long long ticks)
{
	if (active) {
		active->waiting++;
		if (active->wall_step) {
			if (!has_timeout || active->waiting > 2) _exit(102);
			active->wait_ticks[active->waiting - 1] = ticks;
		}
		if (sem_post(&active->checkpoint)) _exit(91);
		if (active->waiting == 1) {
			if (__plat_wait_one(active->release.__handle, 0, 0, 0) != __PLAT_WAIT_OK)
				_exit(92);
			if (active->wall_step) active->elapsed_ns = 50000000L;
			if (active->local_signal && raise(SIGUSR1)) _exit(93);
			/* End the first platform wait at the exact checkpoint,
			 * as an alertable wait can do without completing I/O. */
			return __PLAT_WAIT_INTR;
		}
		if (active->wall_step) {
			active->elapsed_ns = 200000000L;
			return __PLAT_WAIT_TIMEOUT;
		}
	}
	return __original_wait_any(handles, count, alertable, has_timeout, ticks);
}

#ifdef __APPLE__
static int platform_clock_active;
static int platform_clock_reads;

int __fixture_perfcounter_get(long long *count, long long *frequency)
{
	if (!platform_clock_active) return __plat_perfcounter_get(count, frequency);
	*count = platform_clock_reads++ ? 1000000000LL : 0;
	*frequency = 1000000000LL;
	return 0;
}

static int test_darwin_platform_clock(void)
{
	__plat_handle_t event;
	int one, any, one_reads;

	if (__plat_event_create(&event) < 0) _exit(103);
	platform_clock_active = 1;
	one = __plat_wait_one(event, 0, 1, -10000);
	one_reads = platform_clock_reads;
	platform_clock_reads = 0;
	any = __original_wait_any(&event, 1, 0, 1, -10000);
	platform_clock_active = 0;
	__plat_close(event);
	if (one != __PLAT_WAIT_TIMEOUT || any != __PLAT_WAIT_TIMEOUT ||
	    one_reads != 2 || platform_clock_reads != 2) {
		fprintf(stderr, "Darwin timed wait: one=%d/%d any=%d/%d clock reads\n",
		        one, one_reads, any, platform_clock_reads);
		return 1;
	}
	return 0;
}
#endif

static void *wait_for_io(void *arg)
{
	struct wait_case *test = arg;
	const struct aiocb *list[] = {&test->request};
	const struct timespec timeout = {0, 200000000L};
	active = test;
	test->result = aio_suspend(list, 1, test->wall_step ? &timeout : NULL);
	test->error = errno;
	test->handled = signal_count;
	active = NULL;
	if (sem_post(&test->checkpoint)) _exit(94);
	return NULL;
}

static int run(int local_signal, int wall_step)
{
	struct wait_case test = {0};
	char byte = 0;
	int descriptors[2];
	pthread_t thread;
	int ok;

	if (pipe(descriptors) || sem_init(&test.checkpoint, 0, 0) ||
	    sem_init(&test.release, 0, 0)) _exit(95);
	test.request.aio_fildes = descriptors[0];
	test.request.aio_buf = &byte;
	test.request.aio_nbytes = 1;
	test.request.aio_sigevent.sigev_notify = SIGEV_NONE;
	test.local_signal = local_signal;
	test.wall_step = wall_step;
	if (aio_read(&test.request) || pthread_create(&thread, NULL, wait_for_io, &test) ||
	    sem_wait(&test.checkpoint) || aio_error(&test.request) != EINPROGRESS)
		_exit(96);

	if ((!local_signal && !wall_step && (raise(SIGUSR1) || signal_count != 1)) ||
	    sem_post(&test.release) ||
	    sem_wait(&test.checkpoint)) _exit(97);
	/* For timed cases, keep the request pending until the waiter has
	 * returned, so completion cannot hide a wrong timeout or errno. */
	if (wall_step && pthread_join(thread, NULL)) _exit(98);
	if (write(descriptors[1], "x", 1) != 1 ||
	    (!wall_step && pthread_join(thread, NULL))) _exit(98);
	ok = local_signal ? test.result == -1 && test.error == EINTR && test.handled == 1 :
	     test.result == 0 && test.waiting >= 2 && test.handled == 0;
	if (wall_step) {
		if (local_signal)
			ok = ok && test.waiting == 1;
		else
			ok = test.result == -1 && test.error == EAGAIN && !test.handled &&
			     test.waiting == 2 && test.wait_ticks[1] == -1500000;
		ok = ok && test.wait_ticks[0] == -2000000;
	}
	if (!ok)
		fprintf(stderr, "aio_suspend: local=%d wall step=%d result=%d errno=%d waits=%d ticks=%lld/%lld\n",
		        local_signal, wall_step, test.result, test.error, test.waiting,
		        test.wait_ticks[0], test.wait_ticks[1]);
	{
		const struct aiocb *list[] = {&test.request};
		if (aio_suspend(list, 1, NULL) || aio_return(&test.request) != 1 ||
		    byte != 'x') _exit(99);
	}
	if (close(descriptors[0]) || close(descriptors[1]) ||
	    sem_destroy(&test.checkpoint) || sem_destroy(&test.release)) _exit(100);
	return !ok;
}

int main(void)
{
	int failures;
	if (signal(SIGUSR1, caught) == SIG_ERR) return 90;
	failures = run(0, 0);
	failures += run(1, 0);
	failures += run(0, 3600);
	failures += run(0, -3600);
	failures += run(1, 3600);
#ifdef __APPLE__
	failures += test_darwin_platform_clock();
#endif
	if (!failures) puts("posix-aio-signal: all tests passed");
	return failures;
}
