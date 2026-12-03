/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include <aio.h>
#include <errno.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdio.h>
#include <unistd.h>
#include "libc.h"
#include "plat_thread.h"

struct wait_case {
	struct aiocb request;
	sem_t checkpoint;
	sem_t release;
	int local_signal;
	int waiting;
	int result;
	int error;
	int handled;
};
static __thread struct wait_case *active;
static __thread volatile sig_atomic_t signal_count;

static void caught(int sig)
{
	(void)sig;
	signal_count++;
}

int __original_wait_any(__plat_handle_t *, unsigned, int, int, long long);

int __plat_wait_any(__plat_handle_t *handles, unsigned count, int alertable,
                   int has_timeout, long long ticks)
{
	if (active) {
		active->waiting++;
		if (sem_post(&active->checkpoint)) _exit(91);
		if (active->waiting == 1) {
			if (__plat_wait_one(active->release.__handle, 0, 0, 0) != __PLAT_WAIT_OK)
				_exit(92);
			if (active->local_signal && raise(SIGUSR1)) _exit(93);
			/* End the first platform wait at the exact checkpoint,
			 * as an alertable wait can do without completing I/O. */
			return __PLAT_WAIT_INTR;
		}
	}
	return __original_wait_any(handles, count, alertable, has_timeout, ticks);
}

static void *wait_for_io(void *arg)
{
	struct wait_case *test = arg;
	const struct aiocb *list[] = {&test->request};
	active = test;
	test->result = aio_suspend(list, 1, NULL);
	test->error = errno;
	test->handled = signal_count;
	active = NULL;
	if (sem_post(&test->checkpoint)) _exit(94);
	return NULL;
}

static int run(int local_signal)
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
	if (aio_read(&test.request) || pthread_create(&thread, NULL, wait_for_io, &test) ||
	    sem_wait(&test.checkpoint) || aio_error(&test.request) != EINPROGRESS)
		_exit(96);

	if ((!local_signal && (raise(SIGUSR1) || signal_count != 1)) || sem_post(&test.release) ||
	    sem_wait(&test.checkpoint)) _exit(97);
	if (write(descriptors[1], "x", 1) != 1 ||
	    pthread_join(thread, NULL)) _exit(98);
	ok = local_signal ? test.result == -1 && test.error == EINTR && test.handled == 1 :
	     test.result == 0 && test.waiting >= 2 && test.handled == 0;
	if (!ok)
		fprintf(stderr, "aio_suspend: local=%d result=%d errno=%d waits=%d\n",
		        local_signal, test.result, test.error, test.waiting);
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
	failures = run(0);
	failures += run(1);
	if (!failures) puts("posix-aio-signal: all tests passed");
	return failures;
}
