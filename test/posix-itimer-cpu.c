/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/resource.h>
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

static long long micros(struct timeval value)
{
	return (long long)value.tv_sec * 1000000 + value.tv_usec;
}

static int consume_user_cpu(void)
{
	struct timespec start, now;
	struct rusage usage;
	volatile unsigned long value = 1;
	long long user_start;

	CHECK(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
	CHECK(getrusage(RUSAGE_SELF, &usage) == 0);
	user_start = micros(usage.ru_utime);
	do {
		for (int i = 0; i < 100000; i++) value = value * 3 + 1;
		CHECK(getrusage(RUSAGE_SELF, &usage) == 0);
		CHECK(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
		CHECK(now.tv_sec - start.tv_sec < 20);
	} while (micros(usage.ru_utime) - user_start < 280000);
	return 0;
}

static int test_notifications(void)
{
	const struct timespec idle = {0, 300000000}, wait = {2, 0}, no_wait = {0, 0};
	const struct itimerval virtual = {{0, 70000}, {0, 80000}};
	const struct itimerval prof = {{0, 90000}, {0, 110000}};
	const struct itimerval stop = {0};
	struct itimerval state;
	sigset_t both, virtual_set, prof_set, previous;
	siginfo_t info;

	CHECK(sigemptyset(&virtual_set) == 0 && sigaddset(&virtual_set, SIGVTALRM) == 0);
	CHECK(sigemptyset(&prof_set) == 0 && sigaddset(&prof_set, SIGPROF) == 0);
	both = virtual_set;
	CHECK(sigaddset(&both, SIGPROF) == 0);
	CHECK(sigprocmask(SIG_BLOCK, &both, &previous) == 0);

	CHECK(setitimer(ITIMER_VIRTUAL, &virtual, &state) == 0);
	CHECK(micros(state.it_value) == 0 && micros(state.it_interval) == 0);
	CHECK(setitimer(ITIMER_PROF, &prof, &state) == 0);
	CHECK(micros(state.it_value) == 0 && micros(state.it_interval) == 0);
	CHECK(nanosleep(&idle, NULL) == 0);
	CHECK(sigtimedwait(&both, &info, &no_wait) == -1 && errno == EAGAIN);
	CHECK(getitimer(ITIMER_VIRTUAL, &state) == 0 && micros(state.it_value) > 0);
	CHECK(getitimer(ITIMER_PROF, &state) == 0 && micros(state.it_value) > 0);

	CHECK(consume_user_cpu() == 0);
	CHECK(sigtimedwait(&virtual_set, &info, &wait) == SIGVTALRM);
	CHECK(info.si_signo == SIGVTALRM);
	CHECK(sigtimedwait(&prof_set, &info, &wait) == SIGPROF);
	CHECK(info.si_signo == SIGPROF);

	/* Leave both signals pending across several CPU intervals, then stop
	 * the schedules and verify each standard signal occupies one slot. */
	CHECK(consume_user_cpu() == 0);
	CHECK(nanosleep(&idle, NULL) == 0);
	CHECK(setitimer(ITIMER_VIRTUAL, &stop, &state) == 0);
	CHECK(micros(state.it_interval) == micros(virtual.it_interval));
	CHECK(setitimer(ITIMER_PROF, &stop, &state) == 0);
	CHECK(micros(state.it_interval) == micros(prof.it_interval));
	CHECK(sigtimedwait(&virtual_set, &info, &no_wait) == SIGVTALRM);
	CHECK(sigtimedwait(&prof_set, &info, &no_wait) == SIGPROF);
	CHECK(sigtimedwait(&both, &info, &no_wait) == -1 && errno == EAGAIN);
	CHECK(sigprocmask(SIG_SETMASK, &previous, NULL) == 0);
	return 0;
}

static int test_fork(void)
{
	const struct itimerval armed = {{3, 0}, {20, 0}}, stop = {0};
	const struct itimerval invalid = {{0, 1000000}, {1, 0}};
	const int kinds[] = {ITIMER_VIRTUAL, ITIMER_PROF};
	struct itimerval state;
	int status;

	for (unsigned int i = 0; i < sizeof kinds / sizeof kinds[0]; i++) {
		CHECK(setitimer(kinds[i], &armed, NULL) == 0);
		CHECK(setitimer(kinds[i], &invalid, NULL) == -1 && errno == EINVAL);
	}
	pid_t child = fork();
	CHECK(child >= 0);
	if (child == 0) {
		for (unsigned int i = 0; i < sizeof kinds / sizeof kinds[0]; i++)
			if (getitimer(kinds[i], &state) != 0 ||
			    micros(state.it_value) || micros(state.it_interval)) _exit(2);
		_exit(0);
	}
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	for (unsigned int i = 0; i < sizeof kinds / sizeof kinds[0]; i++) {
		CHECK(setitimer(kinds[i], &stop, &state) == 0);
		/* The kernel may round an armed CPU deadline to a clock tick. */
		CHECK(micros(state.it_value) > 0);
		CHECK(micros(state.it_interval) == 3000000);
	}
	return 0;
}

int main(void)
{
#ifdef _SPICULE_NATIVE_BUILD
	const struct itimerval periodic = {{0, 20000}, {0, 20000}};
	const int kinds[] = {ITIMER_VIRTUAL, ITIMER_PROF};
	struct itimerval value;

	for (unsigned int i = 0; i < sizeof kinds / sizeof kinds[0]; i++) {
		CHECK(setitimer(kinds[i], &periodic, NULL) == -1 && errno == EAGAIN);
		CHECK(getitimer(kinds[i], &value) == 0);
		CHECK(micros(value.it_value) == 0 && micros(value.it_interval) == 0);
	}
	puts("CPU interval timers remain disarmed when the sanitizer shim refuses them");
#else
	CHECK(test_notifications() == 0);
	CHECK(test_fork() == 0);
	puts("CPU interval timer accounting, coalescing, and fork passed");
#endif
	return 0;
}
