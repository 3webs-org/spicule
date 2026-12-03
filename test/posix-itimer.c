/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

#define _GNU_SOURCE
#include <errno.h>
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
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

#ifdef _WIN32
static int expect_disarmed(void)
{
	struct itimerval value;
	for (int which = ITIMER_REAL; which <= ITIMER_PROF; which++) {
		CHECK(getitimer(which, &value) == 0);
		CHECK(timeval_zero(value.it_value) && timeval_zero(value.it_interval));
	}
	return 0;
}

static int read_cpu_budget(int which, time_t period, long long *budget)
{
	struct itimerval timer;
	CHECK(getitimer(which, &timer) == 0);
	CHECK(timer.it_interval.tv_sec == period && timer.it_interval.tv_usec == 0);
	CHECK(timer.it_value.tv_sec > period && timer.it_value.tv_sec <= 40);
	*budget = timer.it_value.tv_sec * 1000000 + timer.it_value.tv_usec;
	return 0;
}

static int expect_exec_timer(int argc, char **argv)
{
	const struct timespec zero_wait = {0, 0};
	const struct itimerval stop = {0};
	struct itimerval timer;
	struct sigaction action;
	sigset_t current, pending_set;
	long long budget;

	CHECK(argc == 4);
	CHECK(getitimer(ITIMER_REAL, &timer) == 0);
	CHECK(timer.it_interval.tv_sec == 7 && timer.it_interval.tv_usec == 0);
	/* The original REAL arm started at 30s and its source process
	 * waited a second before exec. Its interval is distinct. */
	CHECK(timer.it_value.tv_sec > 7 && timer.it_value.tv_sec <= 29);
	CHECK(read_cpu_budget(ITIMER_VIRTUAL, 5, &budget) == 0);
	CHECK(budget <= strtoll(argv[2], NULL, 10));
	CHECK(read_cpu_budget(ITIMER_PROF, 9, &budget) == 0);
	CHECK(budget <= strtoll(argv[3], NULL, 10));

	CHECK(sigprocmask(SIG_SETMASK, NULL, &current) == 0);
	CHECK(sigismember(&current, SIGALRM) == 1);
	CHECK(sigismember(&current, SIGVTALRM) == 1);
	CHECK(sigismember(&current, SIGPROF) == 1);
	CHECK(sigaction(SIGPROF, NULL, &action) == 0);
	CHECK(action.sa_handler == SIG_IGN);
	CHECK(sigemptyset(&pending_set) == 0);
	CHECK(sigaddset(&pending_set, SIGALRM) == 0);
	CHECK(sigtimedwait(&pending_set, NULL, &zero_wait) == SIGALRM);
	CHECK(sigemptyset(&pending_set) == 0);
	CHECK(sigaddset(&pending_set, SIGVTALRM) == 0);
	CHECK(sigtimedwait(&pending_set, NULL, &zero_wait) == SIGVTALRM);
	CHECK(sigtimedwait(&pending_set, NULL, &zero_wait) == -1 && errno == EAGAIN);

	for (int which = ITIMER_REAL; which <= ITIMER_PROF; which++)
		CHECK(setitimer(which, &stop, NULL) == 0);
	return 0;
}

static int expect_exec_alarm(void)
{
	struct sigaction action;
	struct itimerval timer;
	CHECK(getitimer(ITIMER_REAL, &timer) == 0);
	CHECK(timer.it_value.tv_sec > 0 && timer.it_value.tv_sec <= 30);
	CHECK(timeval_zero(timer.it_interval));
	CHECK(sigaction(SIGALRM, NULL, &action) == 0);
	CHECK(action.sa_handler == SIG_IGN);
	CHECK(alarm(0) > 0);
	return 0;
}

static int arm_exec_cpu_timers(void)
{
	const struct itimerval virtual = {{5, 0}, {25, 0}}, prof = {{9, 0}, {35, 0}};
	CHECK(setitimer(ITIMER_VIRTUAL, &virtual, NULL) == 0);
	CHECK(setitimer(ITIMER_PROF, &prof, NULL) == 0);
	return 0;
}

static int consume_exec_cpu_budget(void)
{
	struct timespec start, now;
	CHECK(clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &start) == 0);
	do {
		for (volatile unsigned count = 0; count < 100000; count++) {}
		CHECK(clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &now) == 0);
	} while ((now.tv_sec - start.tv_sec) * 1000 +
	         (now.tv_nsec - start.tv_nsec) / 1000000 < 150);
	return 0;
}

static int test_exec_handoff(char *self)
{
	const struct itimerval armed = {{7, 0}, {30, 0}}, stop = {0};
	const struct timespec settle = {1, 0};
	char malformed[] = "posix-itimer-exec-XXXXXX.exe";
	char *const spawn_args[] = {self, "--expect-disarmed", NULL};
	char virtual_budget[24], prof_budget[24];
	char *const exec_timer_args[] = {self, "--expect-exec-timer", virtual_budget, prof_budget, NULL};
	char *const exec_alarm_args[] = {self, "--expect-exec-alarm", NULL};
	struct itimerval value;
	pid_t child;
	int fd, status, failure;
	long long before_virtual, before_prof, after;

	CHECK(setitimer(ITIMER_REAL, &armed, NULL) == 0);
	CHECK(arm_exec_cpu_timers() == 0);
	CHECK(posix_spawn(&child, self, NULL, NULL, spawn_args, environ) == 0);
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);

	/* Pass execve's normal path checks but fail native image creation.
	 * The failed handoff must not cancel or restart the parent's timer. */
	fd = mkstemps(malformed, 4);
	CHECK(fd >= 0);
	CHECK(write(fd, "invalid executable image\n", 25) == 25);
	CHECK(close(fd) == 0);
	CHECK(chmod(malformed, 0700) == 0);
	CHECK(read_cpu_budget(ITIMER_VIRTUAL, 5, &before_virtual) == 0);
	CHECK(read_cpu_budget(ITIMER_PROF, 9, &before_prof) == 0);
	failure = execve(malformed, spawn_args, environ);
	status = errno;
	CHECK(unlink(malformed) == 0);
	CHECK(failure == -1 && status == ENOEXEC);
	CHECK(getitimer(ITIMER_REAL, &value) == 0);
	CHECK(value.it_value.tv_sec > 0 && value.it_value.tv_sec < 30);
	CHECK(value.it_interval.tv_sec == 7 && value.it_interval.tv_usec == 0);
	CHECK(read_cpu_budget(ITIMER_VIRTUAL, 5, &after) == 0 && after <= before_virtual);
	CHECK(read_cpu_budget(ITIMER_PROF, 9, &after) == 0 && after <= before_prof);
	for (int which = ITIMER_REAL; which <= ITIMER_PROF; which++)
		CHECK(setitimer(which, &stop, NULL) == 0);

	child = fork();
	CHECK(child >= 0);
	if (child == 0) {
		sigset_t cpu;
		if (sigemptyset(&cpu) != 0 || sigaddset(&cpu, SIGVTALRM) != 0 ||
		    sigaddset(&cpu, SIGPROF) != 0 || sigprocmask(SIG_BLOCK, &cpu, NULL) != 0 ||
		    signal(SIGPROF, SIG_IGN) == SIG_ERR ||
		    setitimer(ITIMER_REAL, &armed, NULL) != 0 || arm_exec_cpu_timers() ||
		    nanosleep(&settle, NULL) != 0 || consume_exec_cpu_budget() ||
		    raise(SIGALRM) != 0 || raise(SIGVTALRM) != 0 ||
		    read_cpu_budget(ITIMER_VIRTUAL, 5, &before_virtual) ||
		    read_cpu_budget(ITIMER_PROF, 9, &before_prof)) _exit(2);
		snprintf(virtual_budget, sizeof virtual_budget, "%lld", before_virtual);
		snprintf(prof_budget, sizeof prof_budget, "%lld", before_prof);
		execve(self, exec_timer_args, environ);
		_exit(3);
	}
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);

	child = fork();
	CHECK(child >= 0);
	if (child == 0) {
		if (signal(SIGALRM, SIG_IGN) == SIG_ERR) _exit(2);
		alarm(30);
		execve(self, exec_alarm_args, environ);
		_exit(3);
	}
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	return 0;
}

#endif

int main(int argc, char **argv)
{
#ifdef _SPICULE_NATIVE_BUILD
	/* The sanitizer host can arm the native alarm shim, but cannot
	 * start a background timer manager. A failed replacement must
	 * leave the existing alarm armed. */
	const struct itimerval periodic = {{0, 20000}, {0, 20000}};
	struct itimerval value;
	(void)argc;
	(void)argv;
	CHECK(alarm(30) == 0);
	CHECK(setitimer(ITIMER_REAL, &periodic, NULL) == -1 && errno == EAGAIN);
	CHECK(getitimer(ITIMER_REAL, &value) == 0);
	CHECK(timeval_zero(value.it_interval) && !timeval_zero(value.it_value));
	CHECK(alarm(0) > 0);
	CHECK(getitimer(ITIMER_REAL, &value) == 0 && timeval_zero(value.it_value));
	puts("posix-itimer: sanitizer shim preserved alarm after a rejected replacement");
#else
	sigset_t set, previous;

#ifdef _WIN32
	if (argc > 1) {
		if (!strcmp(argv[1], "--expect-disarmed")) return expect_disarmed();
		if (!strcmp(argv[1], "--expect-exec-timer")) return expect_exec_timer(argc, argv);
		if (!strcmp(argv[1], "--expect-exec-alarm")) return expect_exec_alarm();
		return 2;
	}
#else
	(void)argc;
	(void)argv;
#endif

	CHECK(sigemptyset(&set) == 0);
	CHECK(sigaddset(&set, SIGALRM) == 0);
	CHECK(sigprocmask(SIG_BLOCK, &set, &previous) == 0);
	CHECK(test_periodic_alarm(&set) == 0);
	CHECK(test_fork_and_replacement() == 0);

#ifdef _WIN32
	CHECK(test_exec_handoff(argv[0]) == 0);
#endif
	CHECK(sigprocmask(SIG_SETMASK, &previous, NULL) == 0);
	CHECK(test_alarm_alertable_wait() == 0);
	puts("posix-itimer: all tests passed");
#endif
	return 0;
}
