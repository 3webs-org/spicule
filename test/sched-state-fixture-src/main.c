/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

#include <errno.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

enum interleaving {
	NO_CHANGE,
	UPDATE_PRIORITY,
	REINSTALL_POLICY,
	FAIL_AFTER_UPDATE
};

static enum interleaving interleaving;
static int native_policy = SCHED_OTHER;

static void require(int condition, const char *reason)
{
	if (!condition) {
		fprintf(stderr, "sched state: %s\n", reason);
		exit(1);
	}
}

int sched_fixture_native_get(pid_t pid)
{
	require(pid == 0, "expected a scheduling operation on self");
	return native_policy;
}

int sched_fixture_native_set(pid_t pid, int policy, const struct sched_param *param)
{
	enum interleaving action = interleaving;
	struct sched_param priority = { .sched_priority = 2 };

	require(pid == 0 && policy == SCHED_OTHER && param->sched_priority == 0,
	    "expected a native OTHER/0 transition on self");
	interleaving = NO_CHANGE;
	/* Complete a second public call while the native transition is
	 * pending, at the same logical point as a concurrent caller. */
	switch (action) {
	case UPDATE_PRIORITY:
	case FAIL_AFTER_UPDATE:
		require(sched_setparam(0, &priority) == 0,
		    "interleaved synthetic priority update failed");
		break;
	case REINSTALL_POLICY:
		priority.sched_priority = 1;
		require(sched_setscheduler(0, SCHED_SPORADIC, &priority) == 0,
		    "interleaved synthetic policy install failed");
		break;
	case NO_CHANGE:
		break;
	}
	if (action == FAIL_AFTER_UPDATE) {
		errno = EPERM;
		return -1;
	}
	native_policy = policy;
	return 0;
}

/* The scheduler must never borrow a child-table entry. Only its own
 * production translation unit is redirected here. */
struct __child;
struct __child *sched_fixture_child_find(int pid)
{
	(void)pid;
	require(0, "scheduler borrowed a child-table handle");
	return NULL;
}

static void test_child_existence(void)
{
	int ready[2];
	int status;
	char byte;
	pid_t child;
	struct sched_param param = { .sched_priority = 1 };

	require(pipe(ready) == 0, "could not create child pipe");
	child = fork();
	require(child >= 0, "could not create child");
	if (!child) {
		close(ready[1]);
		_Exit(read(ready[0], &byte, 1) == 0 ? 0 : 1);
	}
	close(ready[0]);
	require(sched_setscheduler(child, SCHED_SPORADIC, &param) == 0,
	    "could not check a live child by PID");
	close(ready[1]);
	require(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
	    WEXITSTATUS(status) == 0, "could not reap the child");
	require(sched_setscheduler(child, SCHED_SPORADIC, &param) == -1 &&
	    errno == ESRCH, "scheduler accepted a reaped child");
}

int main(void)
{
	struct sched_param normal = { .sched_priority = 0 };
	struct sched_param synthetic = { .sched_priority = 1 };
	struct sched_param observed;

	require(sched_setscheduler(0, SCHED_SPORADIC, &synthetic) == 0,
	    "unable to install synthetic policy");
	interleaving = UPDATE_PRIORITY;
	require(sched_setscheduler(0, SCHED_OTHER, &normal) == 0,
	    "native transition failed after concurrent priority update");
	require(sched_getscheduler(0) == SCHED_OTHER,
	    "priority update retained the displaced synthetic policy");

	interleaving = REINSTALL_POLICY;
	require(sched_setscheduler(0, SCHED_OTHER, &normal) == 0,
	    "native transition failed during first synthetic install");
	require(sched_getscheduler(0) == SCHED_SPORADIC,
	    "native transition cleared a first overlapping synthetic policy");

	interleaving = REINSTALL_POLICY;
	require(sched_setscheduler(0, SCHED_OTHER, &normal) == 0,
	    "native transition failed during synthetic reinstall");
	require(sched_getscheduler(0) == SCHED_SPORADIC &&
	    sched_getparam(0, &observed) == 0 && observed.sched_priority == 1,
	    "native transition cleared a distinct overlapping policy installation");

	interleaving = FAIL_AFTER_UPDATE;
	require(sched_setscheduler(0, SCHED_OTHER, &normal) == -1 && errno == EPERM,
	    "failed native transition lost its errno");
	require(sched_getscheduler(0) == SCHED_SPORADIC &&
	    sched_getparam(0, &observed) == 0 && observed.sched_priority == 2,
	    "failed native transition did not preserve the current synthetic state");

	test_child_existence();
	puts("sched state interleavings and child existence passed");
	return 0;
}
