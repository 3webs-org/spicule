/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include <pthread.h>

static int ready;
static int cleanup_count;

#ifdef __TINYC__
int __spicule_aarch64_cas32(volatile int *address, int old_value, int new_value);
#endif

static int worker_ready(void)
{
#ifdef __TINYC__
	return __spicule_aarch64_cas32(&ready, 0, 0);
#else
	return __atomic_load_n(&ready, __ATOMIC_ACQUIRE);
#endif
}

static void publish_ready(int state)
{
#ifdef __TINYC__
	__spicule_aarch64_cas32(&ready, 0, state);
#else
	__atomic_store_n(&ready, state, __ATOMIC_RELEASE);
#endif
}

static void cleanup(void *unused)
{
	(void)unused;
	cleanup_count++;
}

static void *worker(void *unused)
{
	(void)unused;
	if (pthread_setcanceltype(PTHREAD_CANCEL_ASYNCHRONOUS, 0) != 0) {
		publish_ready(-1);
		return 0;
	}
	pthread_cleanup_push(cleanup, 0);
#ifdef __APPLE__
	/* Release the canceller after misaligning SP. No instruction touches
	 * stack memory until the backend enters the ordinary C entry. */
	__asm__ volatile ("mov w9, #1\n"
	                  "sub sp, sp, #8\n"
	                  "stlr w9, [%0]\n"
	                  "1: b 1b" :: "r" (&ready) : "x9", "memory");
	__builtin_unreachable();
#else
	publish_ready(1);
	/* No alertable wait or cancellation point may deliver the request. */
	for (;;)
		__asm__ volatile ("" ::: "memory");
#endif
	pthread_cleanup_pop(0);
	return 0;
}

int main(void)
{
	pthread_t thread;
	void *result = 0;
	int state;
	if (pthread_create(&thread, 0, worker, 0) != 0) return 1;
	do {
		state = worker_ready();
	} while (!state);
	if (state != 1) return 5;
	if (pthread_cancel(thread) != 0) return 2;
	if (pthread_join(thread, &result) != 0) return 3;
	if (result != PTHREAD_CANCELED || cleanup_count != 1) return 4;
	return 0;
}
