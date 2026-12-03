/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
/* NT exposes priority classes and a scheduler quantum, but not distinct
 * POSIX FIFO and round-robin process policies.  Keep the observable
 * policy/priority tuple here so applications can set it and read it back,
 * while include/unistd.h deliberately does not claim the stronger
 * _POSIX_PRIORITY_SCHEDULING option or hard realtime behavior.
 *
 * Foreign-process state is local to the caller.  This is enough to make
 * the process APIs coherent for self and children, including the common
 * set-then-get use, without pretending that another spicule process can
 * see a policy distinction the NT kernel itself does not store.
 *
 * sched_yield.html: "The sched_yield() function shall force the running
 * thread to relinquish the processor until it again becomes the head of
 * its thread list."  RETURN VALUE -- "shall return 0 if it completes
 * successfully, or ... -1 and set errno".  ERRORS -- "No errors are
 * defined."
 *
 * NtYieldExecution() is the NTDLL primitive, and takes no arguments.
 * It returns STATUS_SUCCESS when it actually switched away, and the
 * informational (non-error, high bit clear) STATUS_NO_YIELD_PERFORMED
 * 0x40000024 when there was no other runnable thread to switch to --
 * this is what kernel32's SwitchToThread() turns into a FALSE return.
 *
 * That second case is *not* a POSIX failure: the spec's only
 * requirement is that the caller relinquish the processor, and having
 * relinquished it to a scheduler that immediately handed it back
 * satisfies that. POSIX defines no errors here at all, so there is no
 * errno value that could describe it either. Hence the unconditional
 * 0: the return value is checked for nothing because there is nothing
 * NtYieldExecution can report that POSIX would call a failure.
 *
 * THAT WHOLE PICTURE IS NT-ONLY, and stays true of, and only checked
 * against, the NT build (`#else` below, unchanged). Linux's own
 * sched_setscheduler(2)/sched_getscheduler(2)/sched_setparam(2)/
 * sched_getparam(2)/sched_rr_get_interval(2) are real syscalls with
 * genuine SCHED_FIFO/SCHED_RR enforcement -- an unprivileged caller
 * asking for a realtime policy gets a real [EPERM] from the kernel
 * (CAP_SYS_NICE), not this file's own always-succeeds bookkeeping -- so
 * the Linux build (`#if defined(__linux__)` below) forwards
 * SCHED_OTHER/SCHED_FIFO/SCHED_RR straight to the kernel via the seams
 * in src/internal/plat_misc.h (src/misc/linux/plat_misc.c). ONE POLICY
 * IS THE EXCEPTION EVEN THERE: SCHED_SPORADIC (value 3 in this header)
 * has no Linux kernel equivalent at all -- the real kernel's own policy
 * numbering at slot 3 is SCHED_BATCH, a real, unrelated policy
 * (confirmed against a real host <bits/sched.h>: OTHER=0, FIFO=1, RR=2,
 * BATCH=3, IDLE=5, DEADLINE=6, no sporadic-server slot) -- so forwarding
 * policy 3 as-is would silently set SCHED_BATCH instead of failing or
 * degrading honestly. SCHED_SPORADIC therefore keeps this file's own
 * local bookkeeping on all platforms. On Linux and Darwin only
 * SCHED_SPORADIC is stored locally; other policies are read from the
 * platform. A successful native policy change clears any synthetic
 * record it supersedes. */
#include <sched.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <limits.h>
#include "libc.h"
#include "plat_misc.h"
#include "plat_fd.h"

#define SCHED_STATE_MAX 64
#define SCHED_PRIORITY_MAX 31
#define SCHED_STATE_VALUES ((SCHED_SPORADIC + 1) * (SCHED_PRIORITY_MAX + 1))

/* PID slots are claimed once; a zero value always denotes OTHER/0.
 * Keep policy and priority in one word so a child forked during an
 * update inherits a complete pair and never inherits an owned lock. */
#if defined(__TINYC__)
typedef volatile int sched_atomic_word[1];
#else
#if __GCC_ATOMIC_INT_LOCK_FREE != 2
#error "scheduler state requires lock-free 32-bit atomics"
#endif
typedef _Atomic(int) sched_atomic_word[1];
#endif
typedef char sched_word_must_be_32_bits[
	sizeof(sched_atomic_word) == 4 && sizeof(pid_t) == 4 ? 1 : -1];

struct sched_state {
	sched_atomic_word pid;
	sched_atomic_word value;
};

static struct sched_state states[SCHED_STATE_MAX];
static sched_atomic_word self_state;

/* Represent the word as a one-element array so scalar assignment cannot
 * bypass these operations, including in the TinyCC build. */
static int compare_word(sched_atomic_word *word, int expected, int desired)
{
#if defined(__TINYC__) && (defined(__i386__) || defined(__x86_64__))
	int previous;
	__asm__ __volatile__("lock; cmpxchgl %2, %1"
	    : "=a"(previous), "+m"((*word)[0])
	    : "r"(desired), "0"(expected) : "cc", "memory");
	return previous;
#elif defined(__TINYC__) && defined(__aarch64__) && defined(_WIN32)
	extern int __spicule_aarch64_cas32(volatile int *, int, int);
	return __spicule_aarch64_cas32(&(*word)[0], expected, desired);
#elif defined(__clang__)
	__c11_atomic_compare_exchange_strong(&(*word)[0], &expected, desired,
	    __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
	return expected;
#else
	__atomic_compare_exchange_n(&(*word)[0], &expected, desired, 0,
	    __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
	return expected;
#endif
}

static int load_word(sched_atomic_word *word)
{
#if defined(__TINYC__)
	return compare_word(word, 0, 0);
#elif defined(__clang__)
	return __c11_atomic_load(&(*word)[0], __ATOMIC_SEQ_CST);
#else
	return __atomic_load_n(&(*word)[0], __ATOMIC_SEQ_CST);
#endif
}

static int pack_state(int policy, int priority)
{
	return policy * (SCHED_PRIORITY_MAX + 1) + priority;
}

static int state_policy(int state)
{
	return (state % SCHED_STATE_VALUES) / (SCHED_PRIORITY_MAX + 1);
}

static int state_priority(int state)
{
	return state % (SCHED_PRIORITY_MAX + 1);
}

/* An explicit policy installation starts a new generation. Priorities
 * changed through sched_setparam retain that generation, so finishing a
 * native transition can supersede a priority change on the policy it
 * replaced without discarding a distinct overlapping policy install. */
static int state_generation(int state)
{
	return state / SCHED_STATE_VALUES;
}

static int next_policy_state(int state, int policy, int priority)
{
	int generation = state_generation(state);
	if (generation == INT_MAX / SCHED_STATE_VALUES) generation = 0;
	else generation++;
	return generation * SCHED_STATE_VALUES + pack_state(policy, priority);
}

static int with_state_priority(int state, int priority)
{
	return state - state_priority(state) + priority;
}

static int policy_valid(int policy) __attribute__((__pure__));
static int policy_valid(int policy)
{
	return policy == SCHED_OTHER || policy == SCHED_FIFO ||
	       policy == SCHED_RR || policy == SCHED_SPORADIC;
}

static int priority_min(int policy) __attribute__((__pure__));
static int priority_min(int policy)
{
	return policy == SCHED_OTHER ? 0 : 1;
}

static int priority_valid(int policy, int priority)
{
	return priority >= priority_min(policy) && priority <= SCHED_PRIORITY_MAX;
}

static int process_exists(pid_t pid)
{
	struct __child *child;
	__plat_handle_t process;
	int close_process = 0;
	int alive;

	if (pid == 0 || pid == getpid()) return 1;
	if (pid < 0) { errno = ESRCH; return 0; }
	child = __child_find((int)pid);
	if (child) process = child->h;
	else {
		if (__plat_process_open_checked(pid, &process) < 0) return 0;
		close_process = 1;
	}
	alive = __plat_process_alive(process);
	if (close_process) __plat_process_open_release(process);
	return alive;
}

/* A failed claim returns the competing PID. Checking it before advancing
 * prevents two writers of the same PID from acquiring different slots. */
static sched_atomic_word *state_for(pid_t pid, int create) // NOLINT(bugprone-easily-swappable-parameters) -- PID and creation mode are distinct arguments
{
	if (pid == 0 || pid == getpid()) return &self_state;
	for (int i = 0; i < SCHED_STATE_MAX; i++) {
		int owner = load_word(&states[i].pid);
		if (!owner && create) owner = compare_word(&states[i].pid, 0, pid);
		if (!owner) return create ? &states[i].value : 0;
		if (owner == pid) return &states[i].value;
	}
	return 0;
}

static int read_state(pid_t pid)
{
	sched_atomic_word *word = state_for(pid, 0);
	return word ? load_word(word) : 0;
}

static int set_state(pid_t pid, int policy, int priority) // NOLINT(bugprone-easily-swappable-parameters) -- policy and priority are distinct arguments
{
	sched_atomic_word *word;
	int expected, previous;
	if (!process_exists(pid)) return -1;
	word = state_for(pid, 1);
	if (!word) { errno = EAGAIN; return -1; }
	expected = load_word(word);
	while ((previous = compare_word(word, expected,
	    next_policy_state(expected, policy, priority))) != expected)
		expected = previous;
	return 0;
}

/* -1 is never a real success value here (SCHED_PRIORITY_MAX is the
 * fixed constant 31; priority_min() only returns 0 or 1), so it is an
 * unambiguous "invalid policy" sentinel and the errno write can live
 * in a thin non-pure wrapper below. */
static int priority_max_or_neg1(int policy) __attribute__((__pure__));
static int priority_max_or_neg1(int policy)
{
	return policy_valid(policy) ? SCHED_PRIORITY_MAX : -1;
}

static int priority_min_or_neg1(int policy) __attribute__((__pure__));
static int priority_min_or_neg1(int policy)
{
	return policy_valid(policy) ? priority_min(policy) : -1;
}

int sched_get_priority_max(int policy)
{
	int r = priority_max_or_neg1(policy);
	if (r < 0) errno = EINVAL;
	return r;
}

int sched_get_priority_min(int policy)
{
	int r = priority_min_or_neg1(policy);
	if (r < 0) errno = EINVAL;
	return r;
}

#if defined(__linux__) || defined(__APPLE__)
int sched_getscheduler(pid_t pid)
{
	if (state_policy(read_state(pid)) == SCHED_SPORADIC) return SCHED_SPORADIC;
	return __plat_sched_getscheduler(pid);
}

int sched_getparam(pid_t pid, struct sched_param *param)
{
	int state;
	if (!param) { errno = EINVAL; return -1; }
	state = read_state(pid);
	if (state_policy(state) == SCHED_SPORADIC) {
		param->sched_priority = state_priority(state);
		return 0;
	}
	return __plat_sched_getparam(pid, param);
}

int sched_setparam(pid_t pid, const struct sched_param *param)
{
	sched_atomic_word *word;
	int expected, previous, policy;
	if (!param) { errno = EINVAL; return -1; }
	word = state_for(pid, 0);
	expected = word ? load_word(word) : 0;
	if (word && state_policy(expected) == SCHED_SPORADIC) {
		if (!priority_valid(SCHED_SPORADIC, param->sched_priority)) {
			errno = EINVAL;
			return -1;
		}
		if (!process_exists(pid)) return -1;
		do {
			previous = compare_word(word, expected,
			    with_state_priority(expected, param->sched_priority));
			if (previous == expected) return 0;
			expected = previous;
		} while (state_policy(expected) == SCHED_SPORADIC);
	}

	/* A native priority update must not overwrite a synthetic policy
	 * another caller installed while the syscall was in flight. */
	policy = __plat_sched_getscheduler(pid);
	if (policy < 0) return -1;
	if (!priority_valid(policy, param->sched_priority)) {
		errno = EINVAL;
		return -1;
	}
	return __plat_sched_setparam(pid, param);
}

int sched_setscheduler(pid_t pid, int policy, const struct sched_param *param)
{
	sched_atomic_word *word;
	int expected, generation, previous;
	if (!policy_valid(policy) || !param ||
	    !priority_valid(policy, param->sched_priority)) {
		errno = EINVAL;
		return -1;
	}
	if (policy == SCHED_SPORADIC) return set_state(pid, policy, param->sched_priority);
	word = state_for(pid, 0);
	expected = word ? load_word(word) : 0;
	if (__plat_sched_setscheduler(pid, policy, param) < 0) return -1;
	/* All priority updates on the displaced policy precede this clear.
	 * A concurrent explicit install, including the same policy and
	 * priority, can take effect after the native syscall. */
	generation = state_generation(expected);
	while (word && state_policy(expected) == SCHED_SPORADIC &&
	       state_generation(expected) == generation) {
		previous = compare_word(word, expected, generation * SCHED_STATE_VALUES);
		if (previous == expected) break;
		expected = previous;
	}
	return 0;
}

int sched_rr_get_interval(pid_t pid, struct timespec *interval)
{
	if (!interval) { errno = EINVAL; return -1; }
	return __plat_sched_rr_get_interval(pid, interval);
}
#else
int sched_getscheduler(pid_t pid)
{
	if (!process_exists(pid)) return -1;
	return state_policy(read_state(pid));
}

int sched_getparam(pid_t pid, struct sched_param *param)
{
	if (!param) { errno = EINVAL; return -1; }
	if (!process_exists(pid)) return -1;
	param->sched_priority = state_priority(read_state(pid));
	return 0;
}

int sched_setparam(pid_t pid, const struct sched_param *param)
{
	sched_atomic_word *word;
	int expected, previous, priority;
	if (!param) { errno = EINVAL; return -1; }
	if (!process_exists(pid)) return -1;
	priority = param->sched_priority;
	word = state_for(pid, 0);
	expected = word ? load_word(word) : 0;
	for (;;) {
		int policy = state_policy(expected);
		if (!priority_valid(policy, priority)) {
			errno = EINVAL;
			return -1;
		}
		if (!word) {
			word = state_for(pid, 1);
			if (!word) { errno = EAGAIN; return -1; }
			expected = load_word(word);
			continue;
		}
		previous = compare_word(word, expected, with_state_priority(expected, priority));
		if (previous == expected) return 0;
		expected = previous;
	}
}

int sched_setscheduler(pid_t pid, int policy, const struct sched_param *param)
{
	if (!policy_valid(policy) || !param ||
	    !priority_valid(policy, param->sched_priority)) {
		errno = EINVAL;
		return -1;
	}
	return set_state(pid, policy, param->sched_priority);
}

int sched_rr_get_interval(pid_t pid, struct timespec *interval)
{
	if (!interval) { errno = EINVAL; return -1; }
	if (!process_exists(pid)) return -1;
	interval->tv_sec = 0;
	interval->tv_nsec = 10000000L; /* the 10 ms NT scheduler tick */
	return 0;
}
#endif

int sched_yield(void)
{
	__plat_yield();
	return 0;
}

// NOLINTEND(misc-include-cleaner)
