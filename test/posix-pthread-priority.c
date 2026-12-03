/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

#if defined(_WIN32) || defined(_SPICULE_NATIVE_BUILD)
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include "../src/internal/nt.h"

#define CHECK(expr) do { \
	if (!(expr)) { \
		fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); \
		return 1; \
	} \
} while (0)

#ifndef _SPICULE_NATIVE_BUILD
static int check_current_priority(int priority)
{
	THREAD_BASIC_INFORMATION native;
	struct sched_param recorded;
	int policy;

	CHECK(NT_SUCCESS(NtQueryInformationThread(NtCurrentThread(), ThreadBasicInformation,
	                                        &native, sizeof native, NULL)));
	CHECK(native.BasePriority == priority);
	CHECK(pthread_getschedparam(pthread_self(), &policy, &recorded) == 0);
	CHECK(policy == SCHED_OTHER && recorded.sched_priority == priority);
	return 0;
}

static void *check_priority_at_entry(void *argument)
{
	const int *expected = argument;
	return check_current_priority(*expected) ? argument : NULL;
}

static int test_priority_at_entry(void)
{
	pthread_t child, unchanged = pthread_self();
	pthread_attr_t attr;
	struct sched_param priority = { .sched_priority = 1 };
	void *result;

	CHECK(pthread_attr_init(&attr) == 0);
	CHECK(pthread_attr_setschedpolicy(&attr, SCHED_OTHER) == 0);
	CHECK(pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED) == 0);
	CHECK(pthread_attr_setschedparam(&attr, &priority) == 0);
	CHECK(pthread_create(&child, &attr, check_priority_at_entry, &priority.sched_priority) == 0);
	CHECK(pthread_join(child, &result) == 0 && result == NULL);

	priority.sched_priority = 3;
	CHECK(pthread_attr_setschedparam(&attr, &priority) == 0);
	child = unchanged;
	CHECK(pthread_create(&child, &attr, check_priority_at_entry, &priority.sched_priority) == ENOTSUP);
	CHECK(child == unchanged);
	CHECK(pthread_attr_destroy(&attr) == 0);
	return 0;
}
#endif
#endif

int main(void)
{
#if defined(_WIN32) || defined(_SPICULE_NATIVE_BUILD)
	struct sched_param priority = { .sched_priority = 1 };
	pthread_t self = pthread_self();

#ifdef _SPICULE_NATIVE_BUILD
	struct sched_param before, after;
	int before_policy, after_policy;

	CHECK(pthread_getschedparam(self, &before_policy, &before) == 0);
	CHECK(before_policy == SCHED_OTHER && before.sched_priority == 0);
	CHECK(pthread_setschedparam(self, SCHED_OTHER, &priority) == ENOTSUP);
	CHECK(pthread_setschedprio(self, 2) == ENOTSUP);
	CHECK(pthread_getschedparam(self, &after_policy, &after) == 0);
	CHECK(after_policy == before_policy && after.sched_priority == before.sched_priority);
	puts("Hosted NT shim refused pthread priority updates without changing state");
#else
	CHECK(pthread_setschedparam(self, SCHED_OTHER, &priority) == 0);
	CHECK(check_current_priority(1) == 0);
	CHECK(pthread_setschedprio(self, 2) == 0);
	CHECK(check_current_priority(2) == 0);
	CHECK(pthread_setschedprio(self, 3) == ENOTSUP);
	CHECK(check_current_priority(2) == 0);
	CHECK(test_priority_at_entry() == 0);
	CHECK(pthread_setschedprio(self, 0) == 0);
	CHECK(check_current_priority(0) == 0);
	puts("NT pthread priority updates and initial worker priority passed");
#endif
#endif
	return 0;
}
