/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <sys/wait.h>
#include <unistd.h>

static __thread int value = 17;
static __thread int zero;
static __thread volatile sig_atomic_t signal_value = 23;
static __thread unsigned char aligned __attribute__((aligned(65536)));
static volatile sig_atomic_t caught;
static pthread_barrier_t start;
static pthread_key_t key;
static int destructors;

static void receive_signal(int sig)
{
	if (sig == SIGUSR1 && signal_value == 23) {
		signal_value = 31;
		caught = 1;
	}
}

static void cleanup(void *argument)
{
	int expected = *(const int *)argument;
	if (value == expected && zero == expected + 1)
		__atomic_fetch_add(&destructors, 1, __ATOMIC_RELAXED);
}

static void *worker(void *argument)
{
	int id = *(const int *)argument;
	int rc = pthread_barrier_wait(&start);

	if (rc && rc != PTHREAD_BARRIER_SERIAL_THREAD) return argument;
	errno = EDOM;
	if (value != 17 || zero || aligned ||
	    (uintptr_t)&aligned % 65536 || errno != EDOM)
		return argument;
	value = id;
	zero = id + 1;
	if (pthread_setspecific(key, argument)) return argument;
	return 0;
}

static void *fork_worker(void *argument)
{
	int status;
	pid_t child;

	if (value != 17 || zero) return argument;
	value = 59;
	child = fork();
	if (child < 0) return argument;
	if (!child)
		_exit(value == 59 && zero == 0 && aligned == 0 ? 0 : 1);
	if (waitpid(child, &status, 0) != child ||
	    !WIFEXITED(status) || WEXITSTATUS(status) || value != 59)
		return argument;
	return 0;
}

int main(void)
{
	int ids[] = { 41, 43 };
	pthread_t threads[2];
	void *result;
	struct sigaction act = { 0 };

	alarm(15);
	if (pthread_barrier_init(&start, 0, 2) ||
	    pthread_key_create(&key, cleanup) ||
	    pthread_create(&threads[0], 0, worker, &ids[0]) ||
	    pthread_create(&threads[1], 0, worker, &ids[1]))
		return 1;
	for (int i = 0; i < 2; ++i)
		if (pthread_join(threads[i], &result) || result) return 2;
	if (destructors != 2 || value != 17 || zero) return 3;

	act.sa_handler = receive_signal;
	if (sigemptyset(&act.sa_mask) || sigaction(SIGUSR1, &act, 0) ||
	    raise(SIGUSR1) || !caught || signal_value != 31)
		return 4;
	if (pthread_create(&threads[0], 0, fork_worker, &ids[0]) ||
	    pthread_join(threads[0], &result) || result || value != 17)
		return 5;
	if (pthread_key_delete(key) || pthread_barrier_destroy(&start)) return 6;
	alarm(0);
	return 0;
}
