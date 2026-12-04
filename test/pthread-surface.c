/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
/* clock_gettime()/CLOCK_REALTIME are feature-test gated in
 * include/time.h; same define most other tests in test/ already carry for
 * the same reason (see test/posix-glob.c's comment on this exact
 * define). */
#define _GNU_SOURCE
#include <pthread.h>
#include <errno.h>
#include <semaphore.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int fails;

#define CHECK(condition) do { \
	if (!(condition)) { \
		fails++; \
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); \
	} \
} while (0)

static void test_atfork(void)
{
	int i;
	/* Cross the initial eight-handler allocation so the checked
	 * collection-growth path is part of the public integration test. */
	for (i = 0; i < 10; i++) CHECK(pthread_atfork(0, 0, 0) == 0);
}

#ifndef _SPICULE_NATIVE_BUILD
static volatile sig_atomic_t atfork_signal_seen;

static void record_atfork_signal(int signal_number)
{
	atfork_signal_seen = signal_number;
}

static void *queue_atfork_signal(void *argument)
{
	const sigset_t *signals = argument;
	if (pthread_sigmask(SIG_BLOCK, signals, 0) || kill(getpid(), SIGUSR1))
		return argument;
	return 0;
}

static void test_atfork_pending_signal(void)
{
	struct sigaction action = {0}, previous;
	sigset_t signals;
	pthread_t sender;
	void *result = &signals;
	int error;

	action.sa_handler = record_atfork_signal;
	sigemptyset(&action.sa_mask);
	sigemptyset(&signals);
	sigaddset(&signals, SIGUSR1);
	error = sigaction(SIGUSR1, &action, &previous);
	CHECK(error == 0);
	if (error) return;
	error = pthread_create(&sender, 0, queue_atfork_signal, &signals);
	CHECK(error == 0);
	if (!error) {
		CHECK(pthread_join(sender, &result) == 0);
		CHECK(result == 0);
		CHECK(pthread_atfork(0, 0, 0) == 0);
		CHECK(atfork_signal_seen == SIGUSR1);
		CHECK(pthread_sigmask(SIG_UNBLOCK, &signals, 0) == 0);
	}
	CHECK(sigaction(SIGUSR1, &previous, 0) == 0);
}
#endif

struct shared_condition_test {
	pthread_mutex_t mutex;
	pthread_cond_t condition;
	int ready;
	int released;
};

static void test_process_shared_condition(void)
{
	static const char blank[4096];
	char path[] = "pthread-shared-XXXXXX";
	struct shared_condition_test *shared;
	pthread_mutexattr_t mutex_attr;
	pthread_condattr_t cond_attr;
	struct timespec deadline;
	pid_t child;
	int backing;
	ssize_t written;
	int result = 0, status = 0;

	backing = mkstemp(path);
	CHECK(backing >= 0);
	if (backing < 0) return;
	written = write(backing, blank, sizeof blank);
	CHECK(written == sizeof blank);
	if (written != sizeof blank) {
		close(backing);
		unlink(path);
		return;
	}
	shared = mmap(0, sizeof *shared, PROT_READ | PROT_WRITE,
		MAP_SHARED, backing, 0);
	CHECK(close(backing) == 0);
	CHECK(shared != MAP_FAILED);
	if (shared == MAP_FAILED) {
		unlink(path);
		return;
	}
	CHECK(pthread_mutexattr_init(&mutex_attr) == 0);
	CHECK(pthread_mutexattr_setpshared(&mutex_attr, PTHREAD_PROCESS_SHARED) == 0);
	CHECK(pthread_mutex_init(&shared->mutex, &mutex_attr) == 0);
	CHECK(pthread_mutexattr_destroy(&mutex_attr) == 0);
	CHECK(pthread_condattr_init(&cond_attr) == 0);
	CHECK(pthread_condattr_setpshared(&cond_attr, PTHREAD_PROCESS_SHARED) == 0);
	CHECK(pthread_cond_init(&shared->condition, &cond_attr) == 0);
	CHECK(pthread_condattr_destroy(&cond_attr) == 0);
	CHECK(clock_gettime(CLOCK_REALTIME, &deadline) == 0);
	deadline.tv_sec += 5;
	CHECK(pthread_mutex_lock(&shared->mutex) == 0);
	child = fork();
	if (child == 0) {
		if (pthread_mutex_timedlock(&shared->mutex, &deadline)) _exit(1);
		shared->ready = 1;
		result = pthread_cond_signal(&shared->condition);
		while (!shared->released && !result)
			result = pthread_cond_timedwait(&shared->condition, &shared->mutex, &deadline);
		if (pthread_mutex_unlock(&shared->mutex)) _exit(3);
		_exit(result ? 4 : 0);
	}
	CHECK(child > 0);
	if (child > 0) {
		while (!shared->ready && !result)
			result = pthread_cond_timedwait(&shared->condition, &shared->mutex, &deadline);
		CHECK(result == 0);
		shared->released = 1;
		CHECK(pthread_cond_broadcast(&shared->condition) == 0);
	}
	CHECK(pthread_mutex_unlock(&shared->mutex) == 0);
	if (child > 0) {
		CHECK(waitpid(child, &status, 0) == child);
		CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	}
	CHECK(pthread_cond_destroy(&shared->condition) == 0);
	CHECK(pthread_mutex_destroy(&shared->mutex) == 0);
	CHECK(munmap(shared, sizeof *shared) == 0);
	CHECK(unlink(path) == 0);
}

static void test_barrier_attributes(void)
{
	pthread_barrierattr_t attr;
	int pshared = -1;

	CHECK(pthread_barrierattr_init(&attr) == 0);
	CHECK(pthread_barrierattr_getpshared(&attr, &pshared) == 0);
	CHECK(pshared == PTHREAD_PROCESS_PRIVATE);
	CHECK(pthread_barrierattr_setpshared(&attr, PTHREAD_PROCESS_PRIVATE) == 0);
	CHECK(pthread_barrierattr_destroy(&attr) == 0);
}

static void test_mutex_extensions(void)
{
	pthread_mutexattr_t attr;
	pthread_mutex_t mutex;
	struct timespec now;
	int ceiling = -1, old_ceiling = -1;
	int protocol = -1, pshared = -1, robust = -1;

	CHECK(pthread_mutexattr_init(&attr) == 0);
	CHECK(pthread_mutexattr_getpshared(&attr, &pshared) == 0);
	CHECK(pshared == PTHREAD_PROCESS_PRIVATE);
	CHECK(pthread_mutexattr_setpshared(&attr, PTHREAD_PROCESS_PRIVATE) == 0);
	CHECK(pthread_mutexattr_getprotocol(&attr, &protocol) == 0);
	CHECK(protocol == PTHREAD_PRIO_NONE);
	CHECK(pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_NONE) == 0);
	CHECK(pthread_mutexattr_getprioceiling(&attr, &ceiling) == 0);
	CHECK(pthread_mutexattr_setprioceiling(&attr, ceiling) == 0);
	CHECK(pthread_mutexattr_getrobust(&attr, &robust) == 0);
	CHECK(robust == PTHREAD_MUTEX_STALLED);
	CHECK(pthread_mutexattr_setrobust(&attr, PTHREAD_MUTEX_STALLED) == 0);

	CHECK(pthread_mutex_init(&mutex, &attr) == 0);
	CHECK(pthread_mutex_getprioceiling(&mutex, &old_ceiling) == 0);
	CHECK(old_ceiling == ceiling);
	CHECK(pthread_mutex_setprioceiling(&mutex, ceiling, &old_ceiling) == 0);
	CHECK(old_ceiling == ceiling);
	CHECK(clock_gettime(CLOCK_REALTIME, &now) == 0);
	CHECK(pthread_mutex_timedlock(&mutex, &now) == 0);
	CHECK(pthread_mutex_unlock(&mutex) == 0);
	CHECK(pthread_mutex_consistent(&mutex) == EINVAL);
	CHECK(pthread_mutex_destroy(&mutex) == 0);
	CHECK(pthread_mutexattr_destroy(&attr) == 0);
}

static void test_condition_validation(void)
{
	CHECK(pthread_cond_wait(0, 0) == EINVAL);
}

static void test_rwlock_timed_acquisition(void)
{
	pthread_rwlock_t lock;
	struct timespec now;

	CHECK(pthread_rwlock_init(&lock, 0) == 0);
	CHECK(clock_gettime(CLOCK_REALTIME, &now) == 0);
	CHECK(pthread_rwlock_timedrdlock(&lock, &now) == 0);
	CHECK(pthread_rwlock_unlock(&lock) == 0);
	CHECK(pthread_rwlock_timedwrlock(&lock, &now) == 0);
	CHECK(pthread_rwlock_unlock(&lock) == 0);
	CHECK(pthread_rwlock_destroy(&lock) == 0);
}

/* XBD 2.3 Error Numbers: "For each thread of a process, the value of
 * errno shall not be affected by function calls or assignments to
 * errno by other threads."  src/internal/errno.c already implements
 * this as a real `static __thread int __errno_val` (cited there
 * against the same clause plus C11 7.5p2); this is the live,
 * two-thread proof that the promise holds end to end rather than just
 * at the storage-class level -- a thread's own errno must read back
 * unchanged across a sibling thread's own concurrent errno write, and
 * a freshly created thread must not see a value the creator set in
 * its own errno beforehand. */
struct errno_isolation_case {
	sem_t child_set;
	sem_t parent_checked;
	int child_saw_parent_value;
};

static void *errno_isolation_thread(void *argument)
{
	struct errno_isolation_case *c = argument;

	/* Distinct per-thread storage, not a cell shared with the creator:
	 * a brand new thread must not read back the sentinel the parent
	 * set in its own errno before creating this one. */
	c->child_saw_parent_value = (errno == EACCES);

	errno = ENOMEM;
	CHECK(errno == ENOMEM);
	CHECK(sem_post(&c->child_set) == 0);

	/* Held here, still with errno == ENOMEM, while the parent checks
	 * that this write left its own errno untouched. */
	CHECK(sem_wait(&c->parent_checked) == 0);
	return NULL;
}

#if defined(__APPLE__) && !defined(_SPICULE_NATIVE_BUILD)
static volatile sig_atomic_t errno_seen;

static void record_signal_errno(int sig)
{
	int saved = errno;
	(void)sig;
	errno_seen = saved;
	(void)close(-1);
	errno = saved;
}

static int signal_errno_round(int marker)
{
	int status;
	pid_t child;

	/* Let the handler observe the cell before this thread assigns to it. */
	errno_seen = -1;
	if (raise(SIGUSR1) != 0 || errno_seen == -1 ||
	    (errno_seen == EACCES && marker != EACCES))
		return 1;
	errno = marker;
	errno_seen = -1;
	if (raise(SIGUSR1) != 0 || errno_seen != marker || errno != marker)
		return 1;
	child = fork();
	if (child == 0)
		_exit(errno == marker ? 0 : 1);
	if (child < 0 || waitpid(child, &status, 0) != child)
		return 1;
	return !WIFEXITED(status) || WEXITSTATUS(status) != 0;
}

static void *signal_errno_thread(void *argument)
{
	return signal_errno_round(EDOM) ? argument : NULL;
}

static void test_signal_errno(void)
{
	struct sigaction action = {0}, previous;
	pthread_t thread;
	void *result = NULL;

	sigemptyset(&action.sa_mask);
	action.sa_handler = record_signal_errno;
	if (sigaction(SIGUSR1, &action, &previous) != 0) {
		CHECK(0);
		return;
	}
	CHECK(signal_errno_round(EACCES) == 0);
	if (pthread_create(&thread, NULL, signal_errno_thread, &thread) == 0) {
		CHECK(pthread_join(thread, &result) == 0);
		CHECK(result == NULL);
		CHECK(errno == EACCES);
	} else {
		CHECK(0);
	}
	CHECK(sigaction(SIGUSR1, &previous, NULL) == 0);
}
#endif

static void test_errno_thread_isolation(void)
{
#ifdef _SPICULE_NATIVE_BUILD
	/* fuzz/ntstubs.c deliberately refuses NtCreateThreadEx: the native
	 * sanitizer harness has no NT thread/TEB substrate to test against. */
	printf("note: native sanitizer shim has no NT thread substrate; errno isolation skipped\n");
#else
	struct errno_isolation_case c;
	pthread_t th;

	errno = EACCES;
	CHECK(sem_init(&c.child_set, 0, 0) == 0);
	CHECK(sem_init(&c.parent_checked, 0, 0) == 0);
	c.child_saw_parent_value = -1;

	CHECK(pthread_create(&th, NULL, errno_isolation_thread, &c) == 0);

	/* Blocks until the child has both read its own initial errno and
	 * overwritten it with ENOMEM, so the checks below are ordered
	 * after both. */
	CHECK(sem_wait(&c.child_set) == 0);

	CHECK(c.child_saw_parent_value == 0);
	/* The child's assignment to its own errno must not leak back:
	 * this thread's errno is still exactly what it set before
	 * pthread_create(), not the child's ENOMEM. */
	CHECK(errno == EACCES);

	CHECK(sem_post(&c.parent_checked) == 0);
	CHECK(pthread_join(th, NULL) == 0);
	/* The join happens-after the child's own errno write; this
	 * thread's errno must still be untouched by it. */
	CHECK(errno == EACCES);

	CHECK(sem_destroy(&c.child_set) == 0);
	CHECK(sem_destroy(&c.parent_checked) == 0);
#endif
}

/* A REAL, CONFIRMED bug distinct from test_errno_thread_isolation() above:
 * pthread_mutex_destroy() and sem_destroy() (plus several other release
 * paths across pthread_cond.c/pthread_rwlock.c/pthread_sync.c/
 * pthread_tsd.c/mqueue.c) used to release their internal semaphore/event
 * handle via plat_fd.h's generic __plat_close() instead of the sync-domain
 * __plat_sync_close() (see plat_thread.h's own __plat_sync_close() banner).
 * On the Linux backend that handle is a raw mmap(2)'d pointer, not a boxed
 * fd+1, so that close(2) truncated it to a bogus "fd" and clobbered the
 * caller's own errno with EBADF on every one of these teardown paths --
 * confirmed the same way test_errno_thread_isolation() confirms
 * pthread_join()'s: errno must still read back exactly what was set
 * beforehand, immediately after a successful teardown call that has no
 * business touching errno at all.
 *
 * Deliberately does not exercise pthread_cond_wait()/pthread_cond_timedwait()
 * here even though cond_wait()'s per-wait semaphore hits the very same
 * release path: a real, separate, pre-existing bug (cond_wait() calls
 * pthread_mutex_unlock() while still holding __plat_fast_lock(), which
 * pthread_mutex_unlock() also acquires -- a self-deadlock on this
 * non-recursive process-wide spinlock) hangs both forever on this backend,
 * confirmed independently of this fix and disclosed, not addressed, here. */
static void test_errno_sync_close_isolation(void)
{
	pthread_mutex_t mutex;
	sem_t sem;

	errno = EACCES;
	CHECK(pthread_mutex_init(&mutex, 0) == 0);
	CHECK(pthread_mutex_destroy(&mutex) == 0);
	CHECK(errno == EACCES);

	errno = EACCES;
	CHECK(sem_init(&sem, 0, 0) == 0);
	CHECK(sem_destroy(&sem) == 0);
	CHECK(errno == EACCES);
}

int main(void)
{
	test_atfork();
#ifndef _SPICULE_NATIVE_BUILD
	/* This case needs the same NT thread substrate as errno isolation. */
	test_atfork_pending_signal();
#endif
	test_process_shared_condition();
	test_barrier_attributes();
	test_mutex_extensions();
	test_condition_validation();
	test_rwlock_timed_acquisition();
	test_errno_thread_isolation();
#if defined(__APPLE__) && !defined(_SPICULE_NATIVE_BUILD)
	test_signal_errno();
#endif
	test_errno_sync_close_isolation();
	return fails != 0;
}
