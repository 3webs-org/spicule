/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "libc.h"
#include "plat_thread.h"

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
struct masked_waiter {
	int expected;
	int waits;
	sem_t entered;
	sem_t release;
	sem_t finished;
};
static __thread struct wait_case *active;
static __thread struct masked_waiter *masked;
#if defined(__linux__) || defined(__APPLE__)
static __thread sem_t *fork_checkpoint;
#endif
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
#if defined(__linux__) || defined(__APPLE__)
	if (fork_checkpoint) {
		sem_t *entered = fork_checkpoint;
		fork_checkpoint = NULL;
		if (sem_post(entered)) _exit(105);
	}
#endif
	if (masked && ++masked->waits <= 2) {
		/* Public sem_wait also drains pending signals and could let the
		 * eligible worker deliver SIGUSR1 without entering its wait. */
		if (sem_post(&masked->entered) ||
		    __plat_wait_one(masked->release.__handle, 0, 0, 0) != __PLAT_WAIT_OK)
			_exit(94);
	}
	if (active && !active->second_wait) {
		active->second_wait = 1;
		if (sem_post(&active->entered) || sem_wait(&active->release))
			_exit(88);
		/* The controller has handled SIGUSR2 and queued a SIGWINCH
		 * with its default discard disposition. Consume the real
		 * process notification without running a local handler. */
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
	if (raise(SIGUSR2) || usr2 != 1 || usr1 ||
	    __sig_queue_process_info(SIGWINCH, NULL) || sem_post(&test.release) ||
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

static void *wait_with_mask(void *argument)
{
	struct masked_waiter *waiter = argument;
	sigset_t temporary;

	masked = waiter;
	sigemptyset(&temporary);
	sigaddset(&temporary, waiter->expected == SIGUSR1 ? SIGUSR2 : SIGUSR1);
	if (sigsuspend(&temporary) != -1 || errno != EINTR ||
	    usr1 != (waiter->expected == SIGUSR1) ||
	    usr2 != (waiter->expected == SIGUSR2))
		_exit(95);
	masked = NULL;
	if (sem_post(&waiter->finished)) _exit(96);
	return NULL;
}

static void start_masked_waiter(struct masked_waiter *waiter, pthread_t *thread)
{
	if (sem_init(&waiter->entered, 0, 0) || sem_init(&waiter->release, 0, 0) ||
	    sem_init(&waiter->finished, 0, 0) ||
	    pthread_create(thread, NULL, wait_with_mask, waiter) ||
	    sem_wait(&waiter->entered)) _exit(97);
}

static void finish_masked_waiter(struct masked_waiter *waiter, pthread_t thread)
{
	struct timespec deadline;
	if (clock_gettime(CLOCK_REALTIME, &deadline)) _exit(98);
	deadline.tv_sec += 5;
	if (sem_post(&waiter->release) || sem_timedwait(&waiter->finished, &deadline)) {
		fprintf(stderr, "FAIL sigsuspend: waiter with signal %d unblocked lost its notification\n",
		    waiter->expected);
		_exit(99);
	}
	if (pthread_join(thread, NULL) || sem_destroy(&waiter->entered) ||
	    sem_destroy(&waiter->release) || sem_destroy(&waiter->finished))
		_exit(100);
}

static void run_disjoint_masks(int from_timer)
{
	struct masked_waiter eligible = {.expected = SIGUSR1};
	struct masked_waiter ineligible = {.expected = SIGUSR2};
	pthread_t first, second;
	sigset_t blocked, old, pending;
#ifndef __linux__
	timer_t timer;
#endif

	sigemptyset(&blocked);
	sigaddset(&blocked, SIGUSR1);
	sigaddset(&blocked, SIGUSR2);
	if (pthread_sigmask(SIG_BLOCK, &blocked, &old)) _exit(101);
	start_masked_waiter(&eligible, &first);
	start_masked_waiter(&ineligible, &second);

	/* Both workers reached the wait after scanning an empty queue.
	 * Let the SIGUSR1-masked worker consume its notification first. */
	if (from_timer) {
#ifdef __linux__
		/* The Linux backend has no POSIX timer manager. Exercise
		 * the same queue and waiter fan-out as timer expiration. */
		siginfo_t notification = {.si_signo = SIGUSR1, .si_code = SI_TIMER, .si_timerid = -1};
		__sig_lock();
		__sig_queue_timer_signal(&notification);
		__sig_unlock();
#else
		struct sigevent event = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR1};
		const struct itimerspec delay = {.it_value.tv_nsec = 1000000L};
		if (timer_create(CLOCK_MONOTONIC, &event, &timer) ||
		    timer_settime(timer, 0, &delay, NULL)) _exit(113);
#endif
	} else if (kill(getpid(), SIGUSR1)) {
		_exit(114);
	}
	if (sem_post(&ineligible.release) ||
	    sem_wait(&ineligible.entered) || sigpending(&pending) ||
	    sigismember(&pending, SIGUSR1) != 1)
		_exit(102);
	finish_masked_waiter(&eligible, first);
#ifndef __linux__
	if (from_timer && timer_delete(timer)) _exit(115);
#endif

	/* Check the other worker remained in its wait and can take SIGUSR2. */
	if (kill(getpid(), SIGUSR2)) _exit(103);
	finish_masked_waiter(&ineligible, second);
	if (pthread_sigmask(SIG_SETMASK, &old, NULL)) _exit(104);
}

#if defined(__linux__) || defined(__APPLE__)
static void *wait_for_cancellation(void *argument)
{
	const struct timespec delay = {60, 0};

	fork_checkpoint = argument;
	(void)nanosleep(&delay, NULL);
	return NULL;
}

static void run_waiter_lifecycle(void)
{
	struct masked_waiter waiter = {.expected = SIGUSR1};
	sigset_t blocked, old;
	pthread_t sibling, fresh;
	sem_t entered;
	pid_t child;
	void *result;
	int status;

	sigemptyset(&blocked);
	sigaddset(&blocked, SIGUSR1);
	if (pthread_sigmask(SIG_BLOCK, &blocked, &old) ||
	    sem_init(&entered, 0, 0) ||
	    pthread_create(&sibling, NULL, wait_for_cancellation, &entered) ||
	    sem_wait(&entered)) _exit(106);

	child = fork();
	if (child < 0) _exit(107);
	if (child == 0) {
		/* Exercise Spicule's child-side registry reset with a fresh
		 * thread while the original sibling exists only in the parent. */
		start_masked_waiter(&waiter, &fresh);
		if (kill(getpid(), SIGUSR1)) _exit(108);
		finish_masked_waiter(&waiter, fresh);
		_exit(0);
	}

	if (waitpid(child, &status, 0) != child ||
	    !WIFEXITED(status) || WEXITSTATUS(status)) _exit(109);
	if (pthread_cancel(sibling) || pthread_join(sibling, &result) ||
	    result != PTHREAD_CANCELED || sem_destroy(&entered)) _exit(110);

	start_masked_waiter(&waiter, &fresh);
	if (kill(getpid(), SIGUSR1)) _exit(111);
	finish_masked_waiter(&waiter, fresh);
	if (pthread_sigmask(SIG_SETMASK, &old, NULL)) _exit(112);
}
#endif

int main(void)
{
	int failures = 0;
	if (signal(SIGUSR1, count_signal) == SIG_ERR ||
	    signal(SIGUSR2, count_signal) == SIG_ERR) return 93;
	failures += run(WAIT_SUSPEND);
	failures += run(WAIT_PAUSE);
	failures += run(WAIT_SLEEP);
	if (!failures) {
		run_disjoint_masks(0);
		run_disjoint_masks(1);
#if defined(__linux__) || defined(__APPLE__)
		run_waiter_lifecycle();
#endif
		puts("posix-signal-thread-wait: all tests passed");
	}
	return failures;
}
