/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef _WIN32
#include <spawn.h>
#include <string.h>
#include "nt.h"
extern char **environ;
#endif

static void require(int condition, const char *reason)
{
	if (!condition) {
		fprintf(stderr, "sched state: %s\n", reason);
		exit(1);
	}
}

#ifndef _WIN32
enum interleaving {
	NO_CHANGE,
	UPDATE_PRIORITY,
	REINSTALL_POLICY,
	FAIL_AFTER_UPDATE
};

static enum interleaving interleaving;
static int native_policy = SCHED_OTHER;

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

#endif

/* The scheduler must never borrow a child-table entry. Only its own
 * production translation unit is redirected here. */
struct __child;
struct __child *sched_fixture_child_find(int pid)
{
	(void)pid;
	require(0, "scheduler borrowed a child-table handle");
	return NULL;
}

#ifdef _WIN32
#define CHILD_ROLE "--sched-state-child"
#define PENDING_STATUS_CHILD_ROLE "--sched-state-pending-status"


static ULONG child_handle_count(HANDLE observer)
{
	OBJECT_BASIC_INFORMATION info = {0};
	require(NT_SUCCESS(NtQueryObject(observer, ObjectBasicInformation,
	    &info, sizeof info, NULL)), "could not read the child's native handle count");
	return info.HandleCount;
}

static HANDLE open_child_observer(pid_t child)
{
	OBJECT_ATTRIBUTES attributes;
	CLIENT_ID id;
	HANDLE handle = NULL;

	InitializeObjectAttributes(&attributes, NULL, 0, NULL, NULL);
	id.UniqueProcess = (HANDLE)(ULONG_PTR)child;
	id.UniqueThread = NULL;
	require(NT_SUCCESS(NtOpenProcess(&handle, PROCESS_QUERY_INFORMATION | SYNCHRONIZE,
	    &attributes, &id)), "could not open the independent child observer");
	return handle;
}

static void test_dead_child(pid_t child, HANDLE observer)
{
	ULONG before = child_handle_count(observer);

	for (int n = 0; n < 16; n++)
		require(sched_getscheduler(child) == -1 && errno == ESRCH,
		    "scheduler accepted an exited child");
	require(child_handle_count(observer) == before, "exited process query leaked a handle");
}

static void child_pipe(posix_spawn_file_actions_t *actions, int read_end,
                       int write_end, int target)
{
	int source = target == STDIN_FILENO ? read_end : write_end;
	int unused = target == STDIN_FILENO ? write_end : read_end;

	require(posix_spawn_file_actions_addclose(actions, unused) == 0,
	    "could not close unused child pipe end");
	if (source != target) {
		require(posix_spawn_file_actions_adddup2(actions, source, target) == 0,
		    "could not set a child pipe descriptor");
		require(posix_spawn_file_actions_addclose(actions, source) == 0,
		    "could not close extra child pipe descriptor");
	}
}

static void test_child_existence(char *self, int exit_code)
{
	char *child_args[] = {self, exit_code == STATUS_PENDING ? PENDING_STATUS_CHILD_ROLE : CHILD_ROLE, NULL};
	PROCESS_BASIC_INFORMATION process_info = {0};
	struct sched_param param = { .sched_priority = 1 };
	struct sched_param observed;
	posix_spawn_file_actions_t actions;
	LARGE_INTEGER timeout = -150000000LL;
	ULONG before;
	HANDLE observer, duplicate = NULL;
	int gate[2], ready[2], status;
	char byte;
	pid_t child;

	require(pipe(gate) == 0 && pipe(ready) == 0, "could not create child handshake");
	require(posix_spawn_file_actions_init(&actions) == 0, "could not initialize spawn actions");
	child_pipe(&actions, gate[0], gate[1], STDIN_FILENO);
	child_pipe(&actions, ready[0], ready[1], STDOUT_FILENO);
	require(posix_spawn(&child, self, &actions, NULL, child_args, environ) == 0,
	    "could not spawn the child");
	require(posix_spawn_file_actions_destroy(&actions) == 0, "could not destroy spawn actions");
	require(close(gate[0]) == 0 && close(ready[1]) == 0, "could not close unused parent pipe ends");
	require(read(ready[0], &byte, 1) == 1 && byte == 'r' && close(ready[0]) == 0,
	    "child did not reach its gate");

	observer = open_child_observer(child);
	before = child_handle_count(observer);
	require(NT_SUCCESS(NtDuplicateObject(NtCurrentProcess(), observer, NtCurrentProcess(),
	    &duplicate, 0, 0, DUPLICATE_SAME_ACCESS)), "could not duplicate the observer handle");
	require(child_handle_count(observer) == before + 1, "observer did not detect an extra native handle");
	require(NT_SUCCESS(NtClose(duplicate)) && child_handle_count(observer) == before,
	    "observer handle count did not balance");
	require(sched_setscheduler(child, SCHED_SPORADIC, &param) == 0, "scheduler rejected a live child");
	for (int n = 0; n < 16; n++) {
		require(sched_getscheduler(child) == SCHED_SPORADIC, "could not read live child's policy");
		require(sched_getparam(child, &observed) == 0 && observed.sched_priority == 1,
		    "could not read live child's priority");
	}
	require(child_handle_count(observer) == before, "live process query leaked a handle");

	require(write(gate[1], "x", 1) == 1 && close(gate[1]) == 0, "could not release the child");
	require(NtWaitForSingleObject(observer, 0, &timeout) == STATUS_SUCCESS,
	    "child did not exit while retained by the observer");
	require(NT_SUCCESS(NtQueryInformationProcess(observer, ProcessBasicInformation,
	    &process_info, sizeof process_info, NULL)) && process_info.ExitStatus == exit_code,
	    "retained child did not report the expected native exit code");
	test_dead_child(child, observer);
	require(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
	    WEXITSTATUS(status) == (exit_code & 255), "could not reap the child");
	test_dead_child(child, observer);
	require(NT_SUCCESS(NtClose(observer)), "could not close the independent child observer");
}
#else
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

#endif

int main(int argc, char **argv)
{
#ifdef _WIN32
	if (argc == 2 && (strcmp(argv[1], CHILD_ROLE) == 0 ||
	                  strcmp(argv[1], PENDING_STATUS_CHILD_ROLE) == 0)) {
		char byte;
		if (write(STDOUT_FILENO, "r", 1) != 1 ||
		    read(STDIN_FILENO, &byte, 1) != 1 || byte != 'x')
			return 1;
		return strcmp(argv[1], PENDING_STATUS_CHILD_ROLE) == 0 ? STATUS_PENDING : 0;
	}
	test_child_existence(argv[0], 0);
	test_child_existence(argv[0], STATUS_PENDING);
	puts("sched state: NT live, exited and reaped queries balanced native handles");
#else
	(void)argc;
	(void)argv;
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
#endif
	return 0;
}
