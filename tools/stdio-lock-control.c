/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

/* Exercise actual stdio contention. Starting a worker does not show that
 * it reached the lock, so observe the FILE's registered waiter. */
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "../src/stdio/stdio_impl.h"

enum operation { FORMAT_WRITE, FORMAT_READ, FLUSH, CANCEL_WRITE, UNLOCKED_WRITE };

struct contention {
	FILE *stream;
	enum operation operation;
	int finished;
};

static char worker_error;

static _Noreturn void fail(const char *reason)
{
	(void)write(STDERR_FILENO, reason, strlen(reason));
	(void)write(STDERR_FILENO, "\n", 1);
	_Exit(1);
}

static void deadline_expired(int signo)
{
	static const char message[] = "stdio lock control: deadline expired\n";
	(void)signo;
	(void)write(STDERR_FILENO, message, sizeof message - 1);
	_Exit(1);
}

static int perform_operation(const struct contention *test)
{
	char byte;

	switch (test->operation) {
	case CANCEL_WRITE:
	case FORMAT_WRITE:
		return fprintf(test->stream, "%c", 'a') == 1;
	case FORMAT_READ:
		return fscanf(test->stream, "%c", &byte) == 1 && byte == 'x';
	case FLUSH:
		return fflush(test->stream) == 0;
	case UNLOCKED_WRITE:
		return putc_unlocked('a', test->stream) == 'a';
	}
	return 0;
}

static void *contend(void *argument)
{
	struct contention *test = argument;
	int ok;

	if (test->operation == CANCEL_WRITE &&
	    pthread_setcanceltype(PTHREAD_CANCEL_ASYNCHRONOUS, NULL) != 0)
		fail("stdio lock control: could not enable asynchronous cancellation");

	ok = perform_operation(test);
	__atomic_store_n(&test->finished, 1, __ATOMIC_RELAXED);
	return ok ? NULL : &worker_error;
}

static int observed_stream_waiter(const struct contention *test)
{
	const struct timespec interval = { .tv_nsec = 1000000 };
	struct timespec start, now;

	if (clock_gettime(CLOCK_MONOTONIC, &start) != 0)
		fail("stdio lock control: could not sample start time");
	for (;;) {
		if (__atomic_load_n(&test->stream->lock_waiters, __ATOMIC_RELAXED))
			return 1;
		if (__atomic_load_n(&test->finished, __ATOMIC_RELAXED))
			return 0;
		if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 ||
		    now.tv_sec - start.tv_sec >= 5)
			fail("stdio lock control: worker neither waited nor returned");
		(void)nanosleep(&interval, NULL);
	}
}

static void check_contention(enum operation operation)
{
	char buffer[16] = "x";
	struct contention test = {
		.stream = fmemopen(buffer, sizeof buffer, operation == FORMAT_READ ? "r" : "w"),
		.operation = operation
	};
	pthread_t worker;
	void *result;
	int owner;

	if (!test.stream)
		fail("stdio lock control: could not create stream");
	flockfile(test.stream);
	flockfile(test.stream);
	owner = __atomic_load_n(&test.stream->lock_owner, __ATOMIC_RELAXED);
	if (!owner || pthread_create(&worker, NULL, contend, &test) != 0)
		fail("stdio lock control: could not start contention");

	/* The negative fixture uses the actual unlocked entry point. The
	 * owner only checks lock metadata and never touches stream contents
	 * until the worker is joined. A worker completing without a waiter
	 * must be rejected for each of the locked operations. */
	int waited = observed_stream_waiter(&test);
	if (waited && operation == UNLOCKED_WRITE)
		fail("stdio lock control: unlocked fixture unexpectedly waited");
	if (!waited && operation != UNLOCKED_WRITE)
		fail("stdio lock control: locked operation returned without waiting");
	funlockfile(test.stream);
	if (__atomic_load_n(&test.stream->lock_owner, __ATOMIC_RELAXED) != owner)
		fail("stdio lock control: recursive unlock released the stream");

	/* The formatter must install cleanup before the queued cancellation
	 * can execute on the newly acquired stream lock. */
	if (operation == CANCEL_WRITE && pthread_cancel(worker) != 0)
		fail("stdio lock control: could not queue cancellation");
	funlockfile(test.stream);

	if (pthread_join(worker, &result) != 0 ||
	    result != (operation == CANCEL_WRITE ? PTHREAD_CANCELED : NULL))
		fail("stdio lock control: unexpected worker result");
	if (ftrylockfile(test.stream) != 0)
		fail("stdio lock control: completed worker left the stream locked");
	funlockfile(test.stream);
	if (fclose(test.stream) != 0)
		fail("stdio lock control: could not close stream");
	if (operation == CANCEL_WRITE && buffer[0] == 'a')
		fail("stdio lock control: cancelled writer changed stream contents");
}

int main(void)
{
	if (signal(SIGALRM, deadline_expired) == SIG_ERR)
		fail("stdio lock control: could not install watchdog");
	alarm(25);
	check_contention(FORMAT_WRITE);
	check_contention(FORMAT_READ);
	check_contention(FLUSH);
	check_contention(CANCEL_WRITE);
	check_contention(UNLOCKED_WRITE);
	alarm(0);
	puts("stdio lock control: formatter, scanner, flush and cancellation passed");
	return 0;
}
