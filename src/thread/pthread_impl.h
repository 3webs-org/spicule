/* C library internals and platform ABI fields intentionally use the
 * implementation-reserved namespace so they cannot collide with users.
 */
// NOLINTBEGIN(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef PTHREAD_IMPL_H
#define PTHREAD_IMPL_H

#include <pthread.h>
#include <signal.h>
#include "libc.h"
#include "plat_handle.h"

#define PTHREAD_MAGIC 0x50544852u
#define PTHREAD_ATTR_MAGIC ((ULONG_PTR)0x41545452u)

struct __pthread_attr_data {
	ULONG_PTR magic;
	size_t stack_size;
	void *stack_address;
	size_t guard_size;
	int detach_state;
	int scope;
	int inherit_sched;
	int sched_policy;
	int sched_priority;
#ifdef __linux__
	size_t stack_capacity; /* Set only by pthread_attr_setstack. */
#endif
};

struct __pthread_specific {
	pthread_key_t key;
	void *value;
};

struct __pthread {
	unsigned magic;
	__plat_handle_t handle;
	void *result;
	void *(*start)(void *);
	void *argument;
	int detached;
	int exited;
	int joining;
	int joined;
	int cancel_state;
	int cancel_type;
	int cancel_pending;
	int cancel_queued;
	volatile int cancel_running;
	volatile int cancel_unsafe_depth;
	const char *cancel_unsafe_region;
	volatile int cancel_defer_depth;
	int sched_policy SPICULE_GUARDED_BY(__spicule_peb_lock_token);
	int sched_priority SPICULE_GUARDED_BY(__spicule_peb_lock_token);
#ifdef _WIN32
	clockid_t cpu_clock_id;
	struct __pthread *cpu_clock_next;
#endif
	sigset_t sigmask;
	/* Only this thread accesses these fields, including in APC callbacks.
	 * The loader may allocate TLS before our final TLS block is installed.
	 * Until startup publishes readiness, keep signals in this control block. */
	volatile sig_atomic_t apc_ready;
	unsigned early_signals[_NSIG];
	struct __pthread_cleanup *cleanup;
	/* Allocated by pthread_setspecific(), released by
	 * __pthread_run_specific_destructors() -- marking the field lets
	 * AllocationLifetimeChecker see that assignment as a transfer, not a
	 * leak (same idiom as src/util/join.c's struct jline fields). */
	struct __pthread_specific *specific withtok(heap_allocated);
};

/* The target and its APCs share a thread, so the barriers order the
 * compiler's accesses around the volatile phase without inter-thread atomics.
 * In particular, readiness must expose the final TLS and inherited mask. */
static inline void __pthread_apc_set_ready(struct __pthread *thread, sig_atomic_t ready)
{
	__asm__ __volatile__("" : : : "memory");
	thread->apc_ready = ready;
	__asm__ __volatile__("" : : : "memory");
}

static inline int __pthread_apc_is_ready(const struct __pthread *thread)
{
	sig_atomic_t ready = thread->apc_ready;
	__asm__ __volatile__("" : : : "memory");
	return ready != 0;
}

#ifdef _WIN32
/* The caller holds __plat_fast_lock() around registry updates. */
void __pthread_clock_register(struct __pthread *) __attribute__((nonnull(1)));
void __pthread_clock_retire(struct __pthread *) __attribute__((nonnull(1)));
void __pthread_clock_finish(struct __pthread *) __attribute__((nonnull(1)));
void __pthread_clock_reset_after_fork(struct __pthread *);
#endif

extern __thread struct __pthread *__pthread_self_control;
struct __pthread *__pthread_current(void);
int __pthread_is_current(struct __pthread *);
/* self required: dereferenced unconditionally at entry
 * (`if (!self->specific) return;`). */
void __pthread_run_specific_destructors(struct __pthread *) __attribute__((nonnull(1)));
void __pthread_cancel_current(void);
_Noreturn void __pthread_cancel_redirected(void);
void __pthread_testcancel(void);
void __pthread_cancel_unsafe_enter(const char *);
void __pthread_cancel_unsafe_leave(void);
int __pthread_cancel_unsafe_active(pthread_t);
void __pthread_cancel_defer_enter(void);
void __pthread_cancel_defer_leave(void);
void __pthread_shared_lock(volatile int *guard) __attribute__((nonnull(1)));
void __pthread_shared_unlock(volatile int *guard) __attribute__((nonnull(1)));
#define PTHREAD_SHARED_POLL_TICKS 100000LL /* 10 ms */
#define PTHREAD_SHARED_WAIT_LIMIT_TICKS 1000000LL /* 100 ms */

#endif

// NOLINTEND(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
