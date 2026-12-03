/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdio.h>
#include <sys/select.h>
#include <time.h>
#include <unistd.h>
#include "libc.h"
#include "plat_select.h"
#include "plat_thread.h"

enum multiplex_api { SELECT, PSELECT, POLL, MULTIPLEX_COUNT };
enum outcome { READY, INTERRUPTED, THREAD_INTERRUPTED, TIMED_OUT };

struct wait_case {
	enum multiplex_api api;
	enum outcome expected;
	int fd;
	sem_t entered;
	sem_t release;
	sem_t finished;
	int calls;
	int result;
	int error;
	int handled;
	int readable;
	int mask_restored;
	long long clock;
};

static const char *const names[] = { "select", "pselect", "poll" };
static __thread struct wait_case *active;
static __thread volatile sig_atomic_t usr1, usr2;

static void count_signal(int signal)
{
	if (signal == SIGUSR1) usr1++;
	if (signal == SIGUSR2) usr2++;
}

long long __original_now_100ns(void);
long long __plat_now_100ns(void)
{
	if (active && active->expected == TIMED_OUT) return active->clock;
	return __original_now_100ns();
}

NTSTATUS __original_sig_wait_delivery(LARGE_INTEGER *timeout);
NTSTATUS __sig_wait_delivery(LARGE_INTEGER *timeout)
{
	if (!active) return __original_sig_wait_delivery(timeout);
	active->calls++;
	if (active->expected == TIMED_OUT) {
		/* Both waits see actual notifications. Charge only the amount
		 * advanced on the fixture clock during each backend wait. */
		long long requested = active->calls == 1 ? 1000000 : 700000;
		if (active->calls > 2 || !timeout || *timeout != -requested ||
		    __sig_queue_process_info(SIGWINCH, NULL)) _exit(91);
		active->clock += active->calls == 1 ? 300000 : requested;
	} else {
		/* The checkpoint consumes only its gate. Public sem_wait
		 * would also drain pending signals and hide a lost wake. */
		if (sem_post(&active->entered) ||
		    __plat_wait_one(active->release.__handle, 0, 0, 0) != __PLAT_WAIT_OK)
			_exit(92);
	}
	return __original_sig_wait_delivery(timeout);
}

static void multiplex(struct wait_case *test, const sigset_t *temporary)
{
	int timed = test->expected == TIMED_OUT;
	int nfds = test->fd < 0 ? 0 : test->fd + 1;
	fd_set set;

	if (test->api == POLL) {
		struct pollfd fd = {test->fd, POLLIN, 0};
		test->result = poll(&fd, nfds != 0, timed ? 100 : -1);
		test->readable = (fd.revents & POLLIN) != 0;
		return;
	}

	FD_ZERO(&set);
	if (nfds) FD_SET(test->fd, &set);
	if (test->api == PSELECT) {
		const struct timespec timeout = {0, 100000000};
		test->result = pselect(nfds, &set, NULL, NULL,
		    timed ? &timeout : NULL, temporary);
	} else {
		struct timeval timeout = {0, 100000};
		test->result = select(nfds, &set, NULL, NULL, timed ? &timeout : NULL);
	}
	test->readable = nfds && FD_ISSET(test->fd, &set);
}

static void *worker(void *argument)
{
	struct wait_case *test = argument;
	sigset_t temporary, current;
	int before = 1;
	int interrupt = test->expected == INTERRUPTED || test->expected == THREAD_INTERRUPTED;

	sigemptyset(&temporary);
	if (interrupt && test->api != PSELECT) {
		if (pthread_sigmask(SIG_SETMASK, &temporary, NULL)) _exit(93);
		before = 0;
	}
	if (!interrupt) sigaddset(&temporary, SIGUSR1);
	active = test;
	multiplex(test, &temporary);
	test->error = errno;
	active = NULL;
	test->handled = usr1;
	if (pthread_sigmask(SIG_SETMASK, NULL, &current)) _exit(94);
	test->mask_restored = sigismember(&current, SIGUSR1) == before;
	if (sem_post(&test->finished)) _exit(95);
	return NULL;
}

static void take_gate(sem_t *gate, enum multiplex_api api, const char *stage)
{
	struct timespec deadline;
	if (clock_gettime(CLOCK_REALTIME, &deadline)) _exit(96);
	deadline.tv_sec += 5;
	if (sem_timedwait(gate, &deadline)) {
		fprintf(stderr, "FAIL %s: timed out at %s\n", names[api], stage);
		_exit(97);
	}
}

static int run(enum multiplex_api api, enum outcome expected)
{
	struct wait_case test = {.api = api, .expected = expected, .fd = -1};
	pthread_t thread;
	int fds[2], ok;

	if (expected == READY) {
		if (pipe(fds)) _exit(98);
		test.fd = fds[0];
	}
	if (sem_init(&test.entered, 0, 0) || sem_init(&test.release, 0, 0) ||
	    sem_init(&test.finished, 0, 0) || pthread_create(&thread, NULL, worker, &test))
		_exit(99);

	if (expected == READY) {
		take_gate(&test.entered, api, "the first wait");
		if (raise(SIGUSR2) || !usr2 || __sig_queue_process_info(SIGWINCH, NULL) ||
		    sem_post(&test.release)) _exit(100);
		take_gate(&test.entered, api, "the wait after a foreign handler");
		if (write(fds[1], "x", 1) != 1 || sem_post(&test.release)) _exit(101);
	} else if (expected != TIMED_OUT) {
		take_gate(&test.entered, api, "the interruptible wait");
		if (expected == INTERRUPTED ? kill(getpid(), SIGUSR1) : pthread_kill(thread, SIGUSR1))
			_exit(102);
		if (sem_post(&test.release)) _exit(107);
	}
	take_gate(&test.finished, api, "completion");
	if (pthread_join(thread, NULL) || sem_destroy(&test.entered) ||
	    sem_destroy(&test.release) || sem_destroy(&test.finished)) _exit(103);

	if (expected == READY) {
		ok = test.result == 1 && test.readable && !test.handled && test.calls == 2;
		if (close(fds[0]) || close(fds[1])) _exit(104);
	} else if (expected != TIMED_OUT) {
		ok = test.result == -1 && test.error == EINTR && test.handled == 1;
	} else {
		ok = test.result == 0 && !test.handled && test.calls == 2;
	}
	ok = ok && test.mask_restored;
	if (!ok) fprintf(stderr, "FAIL %s case %d: result=%d errno=%d handler=%d waits=%d mask=%d\n",
	    names[api], expected, test.result, test.error, test.handled, test.calls, test.mask_restored);
	return !ok;
}

static int real_timeout_poll(void)
{
	struct timespec before, after;
	long long elapsed;

	if (clock_gettime(CLOCK_MONOTONIC, &before) || poll(NULL, 0, 25) ||
	    clock_gettime(CLOCK_MONOTONIC, &after))
		return 1;
	elapsed = ((long long)after.tv_sec - before.tv_sec) * 1000000000LL +
	          after.tv_nsec - before.tv_nsec;
	if (elapsed >= 20000000LL) return 0;
	fputs("FAIL poll: real finite wait returned before its timeout\n", stderr);
	return 1;
}

static int pending_at_pselect(void)
{
	struct timespec zero = {0, 0};
	sigset_t temporary, current;
	int result, error;

	sigemptyset(&temporary);
	if (raise(SIGUSR1) || usr1) _exit(105);
	result = pselect(0, NULL, NULL, NULL, &zero, &temporary);
	error = errno;
	if (pthread_sigmask(SIG_SETMASK, NULL, &current)) _exit(106);
	if (result == -1 && error == EINTR && usr1 == 1 && sigismember(&current, SIGUSR1))
		return 0;
	fputs("FAIL pselect: signal pending before the temporary unmask\n", stderr);
	return 1;
}

#ifdef _WIN32
NTSTATUS NTAPI __fixture_wait_multiple(ULONG, HANDLE *, ULONG, BOOLEAN, LARGE_INTEGER *);

static ULONG expected_native_count;
static LARGE_INTEGER expected_native_timeout;
static HANDLE native_first;
static int native_wait_seen;

NTSTATUS NTAPI __fixture_wait_multiple(ULONG count, HANDLE *handles, ULONG type,
                                      BOOLEAN alertable, LARGE_INTEGER *timeout)
{
	if (expected_native_count) {
		ULONG i, j;
		if (count != expected_native_count || handles[0] != native_first ||
		    !alertable || !timeout || *timeout != expected_native_timeout)
			_exit(108);
		for (i = 0; i < count; i++)
			for (j = 0; j < i; j++)
				if (handles[j] == handles[i]) _exit(109);
		native_wait_seen++;
	}
	return NtWaitForMultipleObjects(count, handles, type, alertable, timeout);
}

static void check_native_handle_limit(void)
{
	__plat_handle_t handles[67];
	ULONG i;

	if (__plat_event_create(&handles[0])) _exit(110);
	handles[1] = handles[0];
	for (i = 2; i < sizeof handles / sizeof *handles; i++)
		if (__plat_event_create(&handles[i])) _exit(111);
	native_first = handles[0];

	expected_native_count = 2;
	expected_native_timeout = -1000000;
	if (__plat_event_set(handles[0])) _exit(112);
	__plat_wait_multiple(handles, 3, 1000000, 0);

	expected_native_count = 64;
	expected_native_timeout = -__FD_POLL_INTERVAL_TICKS;
	if (__plat_event_set(handles[0])) _exit(113);
	__plat_wait_multiple(handles, sizeof handles / sizeof *handles, 0, 1);
	if (native_wait_seen != 2 ||
	    __plat_wait_one(handles[0], 0, 1, 0) != __PLAT_WAIT_TIMEOUT)
		_exit(114);

	expected_native_count = 0;
	if (__plat_sync_close(handles[0])) _exit(115);
	for (i = 2; i < sizeof handles / sizeof *handles; i++)
		if (__plat_sync_close(handles[i])) _exit(116);
}
#endif

int main(void)
{
	struct sigaction action = {0};
	sigset_t blocked;
	int failures, mode, api;

	action.sa_handler = count_signal;
	sigemptyset(&action.sa_mask);
	if (sigaction(SIGUSR1, &action, NULL) || sigaction(SIGUSR2, &action, NULL))
		return 1;
	sigemptyset(&blocked);
	sigaddset(&blocked, SIGUSR1);
	if (pthread_sigmask(SIG_BLOCK, &blocked, NULL)) return 2;

#ifdef _WIN32
	check_native_handle_limit();
#endif
	failures = real_timeout_poll();
	failures += pending_at_pselect();
	for (api = 0; api < MULTIPLEX_COUNT; api++) {
		failures += run(api, READY);
		failures += run(api, TIMED_OUT);
	}
	for (mode = 0; mode < 2; mode++) {
		action.sa_flags = mode ? SA_RESTART : 0;
		if (sigaction(SIGUSR1, &action, NULL)) return 3;
		for (api = 0; api < MULTIPLEX_COUNT; api++)
			failures += run(api, INTERRUPTED);
	}
#ifndef __linux__
	/* Linux's pthread_kill currently has no remote-thread APC backend. */
	for (api = 0; api < MULTIPLEX_COUNT; api++)
		failures += run(api, THREAD_INTERRUPTED);
#endif
	if (!failures) puts("posix-select-signal: all tests passed");
	return failures ? 1 : 0;
}
