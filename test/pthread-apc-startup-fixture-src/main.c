/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#if defined(__APPLE__)
#include <sys/wait.h>
#include <unistd.h>
#endif
#include "plat_thread.h"

static __plat_handle_t queued;
static struct {
	__plat_apc_fn callback;
	void *thread, *value;
} requests[2];
static unsigned request_count, queued_count;
static volatile sig_atomic_t handled;
static int had_loader_tls, handled_before_fixup, fixture_wait_failed;
#if defined(__APPLE__)
static volatile sig_atomic_t fork_replay, fork_child, fork_failed;
static __plat_handle_t fork_done;
#endif

void __fixture_thread_tls_fixup(void);

int __plat_thread_queue_apc(__plat_handle_t thread, __plat_apc_fn fn,
                            void *arg1, void *arg2)
{
	(void)thread;
	if (queued_count >= request_count) return -1;
	requests[queued_count].callback = fn;
	requests[queued_count].thread = arg1;
	requests[queued_count].value = arg2;
	queued_count++;
	return queued_count == request_count ? __plat_event_set(queued) : 0;
}

void __fixture_thread_tls_fixup(void)
{
	/* On the new thread, make the APC run at the exact boundary where
	 * loader TLS can exist but pthread startup has not adopted it yet.
	 * The nonalertable fixture wait has no dependency on pthread TLS. */
	if (__plat_wait_one(queued, 0, 1, -50000000) == __PLAT_WAIT_OK) {
		had_loader_tls = __plat_thread_tls_ready();
		for (unsigned i = 0; i < request_count; i++)
			requests[i].callback(requests[i].thread, requests[i].value, NULL);
		handled_before_fixup = handled;
	} else {
		fixture_wait_failed = 1;
	}
	__plat_thread_tls_fixup();
}

static void handle_signal(int signo)
{
	(void)signo;
	handled++;
#if defined(__APPLE__)
	if (fork_replay && handled == 1) {
		pid_t pid = _Fork();
		int status;
		if (pid == 0) fork_child = 1;
		else if (pid < 0 || waitpid(pid, &status, 0) != pid ||
		         !WIFEXITED(status) || WEXITSTATUS(status)) fork_failed = 1;
	}
#endif
}

static void *child(void *arg)
{
	const sigset_t *mask = arg;
#if defined(__APPLE__)
	if (fork_replay) {
		if (fork_child) _exit(handled == 1 ? 0 : 1);
		if (__plat_event_set(fork_done)) return (void *)1;
		return handled == 2 && !fork_failed ? NULL : (void *)1;
	}
#endif
	if (!mask)
		return handled == 1 ? NULL : (void *)1;
	sigset_t pending;
	if (handled || sigpending(&pending) || sigismember(&pending, SIGUSR1) != 1)
		return (void *)1;
	if (pthread_sigmask(SIG_UNBLOCK, mask, NULL) || handled != 1)
		return (void *)1;
	return NULL;
}

static void *child_cancel(void *arg)
{
	(void)arg;
	pthread_testcancel();
	return (void *)1;
}

static int run_case(sigset_t *mask, unsigned signals)
{
	pthread_t thread;
	void *result;
	void *expected = signals ? NULL : PTHREAD_CANCELED;
	request_count = signals ? signals : 1;
	queued_count = 0;
	handled = 0;
	had_loader_tls = 0;
	handled_before_fixup = 0;
	fixture_wait_failed = 0;
	if (__plat_event_create(&queued)) return 1;
#if defined(__APPLE__)
	if (fork_replay && __plat_event_create(&fork_done)) return 1;
#endif
	if (pthread_create(&thread, NULL, signals ? child : child_cancel, mask))
		return 1;
	if (!signals && pthread_cancel(thread))
		return 1;
	for (unsigned i = 0; i < signals; i++)
		if (pthread_kill(thread, SIGUSR1)) return 1;
#if defined(__APPLE__)
	/* Do not enter pthread_join's fast-lock transaction while the
	 * worker is in the fork replay exercise. */
	if (fork_replay) {
		if (__plat_wait_one(fork_done, 0, 1, -50000000) != __PLAT_WAIT_OK)
			return 1;
		__plat_sync_close(fork_done);
	}
#endif
	if (pthread_join(thread, &result)) return 1;
	__plat_sync_close(queued);
	if (fixture_wait_failed || !had_loader_tls || handled_before_fixup || result != expected) {
		fprintf(stderr, "startup APC: signals=%u blocked=%d wait_failed=%d loader_tls=%d early_handler=%d result=%p\n",
		        signals, mask != NULL, fixture_wait_failed, had_loader_tls, handled_before_fixup, result);
		return 1;
	}
	return 0;
}

int main(void)
{
	struct sigaction action = {0};
	sigset_t mask;
	action.sa_handler = handle_signal;
	if (sigemptyset(&action.sa_mask) || sigaction(SIGUSR1, &action, NULL) ||
	    sigemptyset(&mask) || sigaddset(&mask, SIGUSR1) ||
	    pthread_sigmask(SIG_UNBLOCK, &mask, NULL) || run_case(NULL, 1) ||
	    pthread_sigmask(SIG_BLOCK, &mask, NULL) || run_case(&mask, 1) ||
	    run_case(NULL, 0))
		return 1;
#if defined(__APPLE__)
	fork_replay = 1;
	if (pthread_sigmask(SIG_UNBLOCK, &mask, NULL) || run_case(NULL, 2))
		return 1;
#endif
	puts("pthread startup preserves targeted signals and cancellation before TLS adoption");
	return 0;
}
