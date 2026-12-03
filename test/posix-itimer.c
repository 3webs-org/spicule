/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

#define _GNU_SOURCE
#include <errno.h>
#include <semaphore.h>
#include <signal.h>
#include <stdio.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(expr) do { \
	if (!(expr)) { \
		fprintf(stderr, "FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #expr, errno); \
		return 1; \
	} \
} while (0)

static volatile sig_atomic_t caught_alarm;

static void catch_alarm(int sig)
{
	(void)sig;
	caught_alarm = 1;
}

static int timeval_zero(struct timeval value)
{
	return value.tv_sec == 0 && value.tv_usec == 0;
}

static int test_periodic_alarm(const sigset_t *set)
{
	const struct timespec settle = {0, 130000000L}, timeout = {2, 0}, zero_wait = {0, 0};
	const struct itimerval periodic = {{0, 20000}, {0, 20000}}, stop = {{0, 0}, {0, 0}};
	struct itimerval old;
	siginfo_t info;

	CHECK(setitimer(ITIMER_REAL, &periodic, &old) == 0);
	CHECK(timeval_zero(old.it_interval) && timeval_zero(old.it_value));
	CHECK(sigtimedwait(set, &info, &timeout) == SIGALRM && info.si_signo == SIGALRM);
	CHECK(sigtimedwait(set, &info, &timeout) == SIGALRM && info.si_signo == SIGALRM);
	CHECK(nanosleep(&settle, NULL) == 0);
	CHECK(setitimer(ITIMER_REAL, &stop, &old) == 0);
	CHECK(old.it_interval.tv_sec == 0 && old.it_interval.tv_usec == 20000);
	CHECK(sigtimedwait(set, &info, &timeout) == SIGALRM);
	CHECK(sigtimedwait(set, &info, &zero_wait) == -1 && errno == EAGAIN);
	return 0;
}

static int test_fork_and_replacement(void)
{
	const struct itimerval timer = {{3, 0}, {20, 0}}, stop = {{0, 0}, {0, 0}};
	const struct itimerval invalid = {{0, 1000000}, {1, 0}};
	struct itimerval old;
	pid_t child;
	int status;
	unsigned remaining;

	CHECK(setitimer(ITIMER_REAL, &timer, NULL) == 0);
	CHECK(setitimer(ITIMER_REAL, &invalid, NULL) == -1 && errno == EINVAL);
	CHECK(getitimer(ITIMER_REAL, &old) == 0);
	CHECK(old.it_interval.tv_sec == 3 && old.it_interval.tv_usec == 0);
	CHECK(!timeval_zero(old.it_value));

	child = fork();
	CHECK(child >= 0);
	if (child == 0) {
		if (getitimer(ITIMER_REAL, &old) != 0 || !timeval_zero(old.it_value) ||
		    !timeval_zero(old.it_interval)) _exit(2);
		_exit(0);
	}
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	remaining = alarm(20);
	CHECK(remaining > 0 && remaining <= 20);
	CHECK(getitimer(ITIMER_REAL, &old) == 0);
	CHECK(timeval_zero(old.it_interval) && !timeval_zero(old.it_value));
	CHECK(ualarm(20000000, 0) > 0);
	CHECK(setitimer(ITIMER_REAL, &stop, &old) == 0);
	CHECK(timeval_zero(old.it_interval) && !timeval_zero(old.it_value));
	CHECK(old.it_value.tv_sec <= 20);
	return 0;
}

static int test_alarm_alertable_wait(void)
{
	struct timespec deadline;
	struct sigaction handler = {0}, old;
	sem_t sem;
	int result, saved_error;

	handler.sa_handler = catch_alarm;
	CHECK(sigemptyset(&handler.sa_mask) == 0);
	CHECK(sigaction(SIGALRM, &handler, &old) == 0);
	CHECK(sem_init(&sem, 0, 0) == 0);
	CHECK(clock_gettime(CLOCK_REALTIME, &deadline) == 0);
	deadline.tv_sec += 5;
	caught_alarm = 0;
	alarm(1);
	result = sem_timedwait(&sem, &deadline);
	saved_error = errno;
	alarm(0);
	CHECK(sem_destroy(&sem) == 0);
	CHECK(sigaction(SIGALRM, &old, NULL) == 0);
	CHECK(result == -1 && saved_error == EINTR && caught_alarm == 1);
	return 0;
}

int main(void)
{
	sigset_t set, previous;

	CHECK(sigemptyset(&set) == 0);
	CHECK(sigaddset(&set, SIGALRM) == 0);
	CHECK(sigprocmask(SIG_BLOCK, &set, &previous) == 0);
	CHECK(test_periodic_alarm(&set) == 0);
	CHECK(test_fork_and_replacement() == 0);
	CHECK(sigprocmask(SIG_SETMASK, &previous, NULL) == 0);
	CHECK(test_alarm_alertable_wait() == 0);
	puts("ITIMER_REAL periodic, coalescing, fork, replacement, and alarm wait passed");
	return 0;
}
