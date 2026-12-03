/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * waitpid past the static seed of the child table (CHILD_MAX_ = 256):
 * spawn 260 copies of ourselves, wait on each by pid, and check that the
 * last four -- the ones that only exist because the table grew onto the
 * heap -- report the right status too.  Uses __spawn rather than fork
 * since Wine cannot fork.
 *
 * The children exit immediately. On native Windows, each group
 * acknowledges startup before the next starts. No child is reaped until
 * all 260 have been spawned, so the table must retain every handle.
 * That makes it a direct test of the table keeping every handle instead
 * of dropping the ones that did not fit.
 *
 * Also checks the wait status encoding itself: every exit code in 0..255
 * must come back as WIFEXITED with that exact code (129..192 used to be
 * mistaken for "killed by a signal"), while a child kill()ed or abort()ed
 * must come back as WIFSIGNALED with the right WTERMSIG.
 */
/* kill() is feature-test gated in include/signal.h; same define most
 * other tests in test/ already carry for the same reason (see
 * test/posix-glob.c's comment on this exact define). */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <signal.h>
#include <poll.h>
#include <sys/wait.h>

int __spawn(const char *, char *const *, char *const *);
#ifdef _WIN32
int __nt_running_under_wine(void);
#endif

static int fails;
#define CHECK(cond) do { if (!(cond)) { fails++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

#define NCHILD 260
#define STARTUP_BATCH 16

static char *self;

/* Spawn a copy of ourselves with its role and optional readiness fd. */
static pid_t spawn_role(const char *role, const char *arg, const char *ready)
{
	char *args[] = { self, (char *)role, (char *)arg, (char *)ready, 0 };
	return __spawn(self, args, 0);
}

/* Every exit code survives the round trip through the wait status. */
static void test_exit_codes(void)
{
	static const int codes[] = { 0, 1, 127, 128, 129, 130, 192, 200, 254, 255 };
	size_t n = sizeof codes / sizeof codes[0], i;
	pid_t pids[sizeof codes / sizeof codes[0]];
	int status;

	for (i = 0; i < n; i++) {
		char num[16];
		sprintf(num, "%d", codes[i]);
		pids[i] = spawn_role("--child", num, 0);
		if (pids[i] <= 0) { printf("FAIL: spawn exit %d: errno %d\n", codes[i], errno); fails++; return; }
	}
	for (i = 0; i < n; i++) {
		status = -1;
		CHECK(waitpid(pids[i], &status, 0) == pids[i]);
		CHECK(WIFEXITED(status));
		CHECK(!WIFSIGNALED(status));
		CHECK(WEXITSTATUS(status) == codes[i]);
		if (!WIFEXITED(status) || WEXITSTATUS(status) != codes[i])
			printf("  exit %d reported status %#x\n", codes[i], status);
	}
}

/* A child kill()ed, and a child that abort()s, are WIFSIGNALED. */
static void test_signal_deaths(void)
{
	pid_t pid;
	int status;

	pid = spawn_role("--sleep", "0", 0);
	if (pid <= 0) { printf("FAIL: spawn --sleep: errno %d\n", errno); fails++; }
	else {
		CHECK(kill(pid, SIGTERM) == 0);
		status = -1;
		CHECK(waitpid(pid, &status, 0) == pid);
		CHECK(WIFSIGNALED(status));
		CHECK(!WIFEXITED(status));
		CHECK(WTERMSIG(status) == SIGTERM);
		CHECK(!WCOREDUMP(status));   /* SIGTERM does not dump core */
		if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGTERM)
			printf("  kill(SIGTERM) reported status %#x\n", status);
	}

	pid = spawn_role("--abort", "0", 0);
	if (pid <= 0) { printf("FAIL: spawn --abort: errno %d\n", errno); fails++; }
	else {
		status = -1;
		CHECK(waitpid(pid, &status, 0) == pid);
		CHECK(WIFSIGNALED(status));
		CHECK(!WIFEXITED(status));
		CHECK(WTERMSIG(status) == SIGABRT);
		CHECK(WCOREDUMP(status));    /* SIGABRT does */
		if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGABRT)
			printf("  abort() reported status %#x\n", status);
	}
}

int main(int argc, char **argv)
{
	pid_t pids[NCHILD];
	int i, status, ready[2], acknowledged = 0, pace = 0;
	const char *ready_arg = 0;
	char descriptor[16];

	self = argv[0];

	if (argc >= 3 && !strcmp(argv[1], "--child")) {
		if (argc == 4 && write(atoi(argv[3]), "r", 1) != 1)
			return 1;
		return atoi(argv[2]) & 0xff;
	}
	if (argc == 3 && !strcmp(argv[1], "--sleep")) {
		sleep(30);
		return 0;
	}
	if (argc == 3 && !strcmp(argv[1], "--abort")) {
		abort();
	}

#ifdef _WIN32
	{
		const char *runtime = getenv("SPICULE_TEST_RUNTIME");
		pace = runtime ? !strcmp(runtime, "windows") : !__nt_running_under_wine();
	}
#endif
	if (pace) {
		if (pipe(ready) < 0) { perror("waitpid-overflow: pipe"); return 1; }
		snprintf(descriptor, sizeof descriptor, "%d", ready[1]);
		ready_arg = descriptor;
	}
	for (i = 0; i < NCHILD; i++) {
		char num[16];
		if (i % 64 == 0) {
			printf("waitpid-overflow: spawned %d of %d children\n", i, NCHILD);
			fflush(stdout);
		}
		sprintf(num, "%d", i % 250 + 1);
		pids[i] = spawn_role("--child", num, ready_arg);
		if (pids[i] <= 0) { printf("FAIL: spawn %d: errno %d\n", i, errno); return 1; }
		/* Native Windows can stall a burst of console initializations.
		 * Keep the burst bounded without consuming any wait status. */
		if (pace && ((i + 1) % STARTUP_BATCH == 0 || i + 1 == NCHILD)) {
			struct pollfd pfd = { .fd = ready[0], .events = POLLIN };
			while (acknowledged <= i) {
				char byte;
				if (poll(&pfd, 1, 15000) != 1 ||
				    read(ready[0], &byte, 1) != 1 || byte != 'r') {
					printf("FAIL: %d of %d children acknowledged startup\n",
					       acknowledged, i + 1);
					return 1;
				}
				acknowledged++;
			}
		}
	}
	if (pace) {
		close(ready[0]);
		close(ready[1]);
	}

	for (i = 0; i < NCHILD; i++) {
		if (i % 64 == 0) {
			printf("waitpid-overflow: reaped %d of %d children\n", i, NCHILD);
			fflush(stdout);
		}
		status = -1;
		CHECK(waitpid(pids[i], &status, 0) == pids[i]);
		CHECK(WIFEXITED(status) && WEXITSTATUS(status) == i % 250 + 1);
		if (!WIFEXITED(status) || WEXITSTATUS(status) != i % 250 + 1)
			printf("  child %d pid %d status %#x\n", i, (int)pids[i], status);
	}

	/* Already reaped: a second wait is ECHILD, because a reaped child has
	 * ceased to exist and is no longer a child of this process.  This
	 * used to pass under Wine and fail on real Windows, where the kernel
	 * process object outlives the last handle and waitpid()'s old
	 * reopen-by-pid fallback resurrected the corpse; that fallback is
	 * gone (src/process/wait.c). */
	errno = 0; CHECK(waitpid(pids[0], &status, 0) == -1 && errno == ECHILD);

	/* A bogus pid, and a live process that is not our child. */
	errno = 0; CHECK(waitpid(4, &status, 0) == -1 && errno == ECHILD);
	errno = 0; CHECK(waitpid(getppid(), &status, WNOHANG) == -1 && errno == ECHILD);
	errno = 0; CHECK(waitpid(getpid(), &status, WNOHANG) == -1 && errno == ECHILD);

	test_exit_codes();
	test_signal_deaths();

	if (fails) printf("%d failures\n", fails);
	else printf("all waitpid-overflow tests passed\n");
	return fails ? 1 : 0;
}
