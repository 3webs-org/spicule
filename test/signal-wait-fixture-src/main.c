/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include "libc.h"

enum wait_kind { WAIT_SUSPEND, WAIT_PAUSE, WAIT_SLEEP };
struct wait_case {
	enum wait_kind kind;
	int result;
	int error;
	int handled;
	int second_wait;
	sem_t entered;
	sem_t release;
};
static __thread struct wait_case *active;
static __thread volatile sig_atomic_t usr1, usr2;

static void count_signal(int signal)
{
	if (signal == SIGUSR1) usr1++;
	if (signal == SIGUSR2) usr2++;
}

/* Only the platform object's original definition is renamed during the
 * diagnostic link. The libc entry points call this checkpoint exactly
 * where they would otherwise enter their platform wait. */
NTSTATUS __original_sig_wait_delivery(LARGE_INTEGER *timeout);
NTSTATUS __sig_wait_delivery(LARGE_INTEGER *timeout)
{
	if (active && !active->second_wait) {
		active->second_wait = 1;
		if (sem_post(&active->entered) || sem_wait(&active->release))
			_exit(88);
		/* The controller has handled SIGUSR2. Consume its real
		 * shared delivery notification at this exact boundary. */
		return __original_sig_wait_delivery(timeout);
	}
	if (active && active->kind != WAIT_SLEEP) {
		active->second_wait++;
		if (raise(SIGUSR1)) _exit(89);
	}
	return __original_sig_wait_delivery(timeout);
}

static void *worker(void *argument)
{
	struct wait_case *test = argument;
	active = test;
	errno = 0;
	if (test->kind == WAIT_SUSPEND) {
		sigset_t temporary;
		sigemptyset(&temporary);
		test->result = sigsuspend(&temporary);
	} else if (test->kind == WAIT_PAUSE) {
		test->result = pause();
	} else {
		struct timespec delay = {0, 100000000};
		test->result = nanosleep(&delay, NULL);
	}
	test->error = errno;
	test->handled = usr1;
	active = NULL;
	return NULL;
}

static int run(enum wait_kind kind)
{
	static const char *const names[] = { "sigsuspend", "pause", "nanosleep" };
	struct wait_case test = {0};
	pthread_t thread;
	int ok;

	test.kind = kind;
	if (sem_init(&test.entered, 0, 0) || sem_init(&test.release, 0, 0) ||
	    pthread_create(&thread, NULL, worker, &test) || sem_wait(&test.entered))
		_exit(90);
	if (raise(SIGUSR2) || usr2 != 1 || usr1 || sem_post(&test.release) ||
	    pthread_join(thread, NULL))
		_exit(91);
	usr2 = 0;
	if (sem_destroy(&test.entered) || sem_destroy(&test.release)) _exit(92);
	ok = kind == WAIT_SLEEP ? test.result == 0 && test.handled == 0 :
	    test.result == -1 && test.error == EINTR &&
	    test.handled == 1 && test.second_wait == 2;
	if (!ok)
		printf("FAIL %s: result=%d errno=%d target handler=%d waits=%d\n",
		    names[kind], test.result, test.error, test.handled, test.second_wait);
	return !ok;
}

int main(void)
{
	int failures = 0;
	if (signal(SIGUSR1, count_signal) == SIG_ERR ||
	    signal(SIGUSR2, count_signal) == SIG_ERR) return 93;
	failures += run(WAIT_SUSPEND);
	failures += run(WAIT_PAUSE);
	failures += run(WAIT_SLEEP);
	if (!failures) puts("posix-signal-thread-wait: all tests passed");
	return failures;
}
