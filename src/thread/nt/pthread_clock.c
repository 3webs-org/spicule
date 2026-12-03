/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

/* A clock ID is process-local and never reused, even after its thread has
 * exited. The live registry also protects the thread handle during a query. */
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include "libc.h"
#include "plat_time.h"
#include "plat_thread.h"
#include "../pthread_impl.h"

#ifdef _WIN32
static pthread_t clock_threads;
static clockid_t last_clock_id = -1;
static void (*clock_exit_hook)(clockid_t id);

void __pthread_clock_set_exit_hook(void (*hook)(clockid_t))
{
	__plat_fast_lock();
	clock_exit_hook = hook;
	__plat_fast_unlock();
}

void __pthread_clock_finish(pthread_t thread)
{
	void (*hook)(clockid_t);
	clockid_t id;

	__plat_fast_lock();
	id = thread->cpu_clock_id;
	hook = clock_exit_hook;
	__plat_fast_unlock();
	/* The timer manager takes the signal lock before the registry lock. */
	if (id && hook) hook(id);
}


void __pthread_clock_register(pthread_t thread)
{
	thread->cpu_clock_next = clock_threads;
	clock_threads = thread;
}

void __pthread_clock_retire(pthread_t thread)
{
	pthread_t *link = &clock_threads;

	while (*link && *link != thread) link = &(*link)->cpu_clock_next;
	if (*link) *link = thread->cpu_clock_next;
	thread->cpu_clock_next = 0;
	thread->cpu_clock_id = 0;
}

void __pthread_clock_reset_after_fork(pthread_t self)
{
	/* Keep the sequence so IDs inherited from the parent remain invalid. */
	clock_threads = 0;
	if (self) {
		self->cpu_clock_id = 0;
		__pthread_clock_register(self);
	}
}

int pthread_getcpuclockid(pthread_t thread, clockid_t *clock)
{
	pthread_t entry;
	int error = ESRCH;

	__plat_fast_lock();
	for (entry = clock_threads; entry && entry != thread; entry = entry->cpu_clock_next) {}
	if (entry) {
		if (!clock) error = EINVAL;
		else if (!entry->handle || entry->handle == NtCurrentThread()) error = EAGAIN;
		else if (!entry->cpu_clock_id && last_clock_id == INT_MIN) error = EAGAIN;
		else {
			if (!entry->cpu_clock_id) entry->cpu_clock_id = --last_clock_id;
			*clock = entry->cpu_clock_id;
			error = 0;
		}
	}
	__plat_fast_unlock();
	return error;
}

int __pthread_clock_cpu_ticks(clockid_t id, long long *kernel, long long *user)
{
	KERNEL_USER_TIMES times = {0};
	NTSTATUS status;

	if (id == CLOCK_THREAD_CPUTIME_ID) {
		status = NtQueryInformationThread(NtCurrentThread(), ThreadTimes,
			&times, sizeof times, 0);
	} else {
		pthread_t entry;

		__plat_fast_lock();
		for (entry = clock_threads; entry && entry->cpu_clock_id != id;
		     entry = entry->cpu_clock_next) {}
		if (!entry || id >= -1) {
			__plat_fast_unlock();
			errno = EINVAL;
			return -1;
		}
		status = NtQueryInformationThread(entry->handle, ThreadTimes,
			&times, sizeof times, 0);
		__plat_fast_unlock();
	}
	if (!NT_SUCCESS(status)) return __set_errno_status(status);
	*kernel = times.KernelTime;
	*user = times.UserTime;
	return 0;
}
#endif
