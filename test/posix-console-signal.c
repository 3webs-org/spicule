/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Feed interrupt bytes through the NT console reader using a pipe as the
 * byte source. This exercises the real service thread without requiring
 * the test runner to supply a console window or keyboard input.
 */
#if defined(_WIN32) && !defined(_SPICULE_NATIVE_BUILD)
#include <errno.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdio.h>
#include <sys/select.h>
#include <time.h>
#include <unistd.h>
#include "../src/internal/libc.h"
#include "../src/internal/conin.h"

static __thread volatile sig_atomic_t interrupts;
static int fails;

#define CHECK(condition) do { \
	if (!(condition)) { \
		printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); \
		fails++; \
	} \
} while (0)

struct interrupt_source {
	int write_end;
	int error;
	sem_t go;
	sem_t read_done;
};

static void record_interrupt(int sig)
{
	(void)sig;
	interrupts++;
}

static void *send_interrupts(void *argument)
{
	struct interrupt_source *source = argument;
	struct timespec deadline;

	if (sem_wait(&source->go) || write(source->write_end, "\003", 1) != 1 ||
	    sem_wait(&source->go) || write(source->write_end, "\003", 1) != 1 ||
	    clock_gettime(CLOCK_REALTIME, &deadline)) {
		source->error = 1;
		return NULL;
	}

	/* Unblock the console read even if the implementation loses SIGINT. */
	deadline.tv_sec += 2;
	if (sem_timedwait(&source->read_done, &deadline) &&
	    write(source->write_end, "?", 1) != 1) source->error = 1;

	if (sem_wait(&source->go) || !__sig_console_interrupt(1))
		source->error = 1;
	return NULL;
}

int main(void)
{
	struct interrupt_source source = {0};
	struct sigaction action = {0}, previous_action;
	sigset_t sigint, previous_mask;
	struct __fd *input;
	struct timeval timeout;
	pthread_t sender;
	char byte;
	int pipefd[2];

	if (pipe(pipefd)) return 1;
	input = __fd_get(pipefd[0]);
	if (!input || __conin_takeover(input->h)) return 1;
	__conin_set_isig(1);

	source.write_end = pipefd[1];
	if (sem_init(&source.go, 0, 0) || sem_init(&source.read_done, 0, 0)) return 1;
	if (sigemptyset(&sigint) || sigaddset(&sigint, SIGINT) ||
	    pthread_sigmask(SIG_BLOCK, &sigint, &previous_mask)) return 1;

	action.sa_handler = record_interrupt;
	if (sigemptyset(&action.sa_mask) || sigaction(SIGINT, &action, &previous_action)) return 1;
	if (pthread_create(&sender, NULL, send_interrupts, &source) ||
	    pthread_sigmask(SIG_UNBLOCK, &sigint, NULL)) return 1;

	/* The sender has SIGINT masked. The waiting application thread runs
	 * the handler even though it is not reading from the console. */
	CHECK(sem_post(&source.go) == 0);
	timeout = (struct timeval){2, 0};
	errno = 0;
	CHECK(select(0, NULL, NULL, NULL, &timeout) == -1 && errno == EINTR);
	CHECK(interrupts == 1);

	CHECK(sem_post(&source.go) == 0);
	errno = 0;
	CHECK(read(pipefd[0], &byte, 1) == -1 && errno == EINTR);
	CHECK(interrupts == 2);
	CHECK(sem_post(&source.read_done) == 0);

	/* Exercise the same routing entry used by the kernel32 callback.
	 * The native console callback ABI is independent of this test. */
	CHECK(sem_post(&source.go) == 0);
	timeout = (struct timeval){2, 0};
	errno = 0;
	CHECK(select(0, NULL, NULL, NULL, &timeout) == -1 && errno == EINTR);
	CHECK(interrupts == 3);
	CHECK(pthread_join(sender, NULL) == 0);
	CHECK(source.error == 0);

	/* An ignored interrupt is still consumed by the line discipline. */
	CHECK(signal(SIGINT, SIG_IGN) != SIG_ERR);
	CHECK(write(pipefd[1], "\003x", 2) == 2);
	CHECK(read(pipefd[0], &byte, 1) == 1 && byte == 'x');
	CHECK(interrupts == 3);

	/* Bytes become readable before the service handles an interrupt from
	 * the same chunk. Keep SIGINT ignored until the service reaches EOF. */
	CHECK(close(pipefd[1]) == 0);
	CHECK(read(pipefd[0], &byte, 1) == 0);
	CHECK(sigaction(SIGINT, &previous_action, NULL) == 0);
	CHECK(pthread_sigmask(SIG_SETMASK, &previous_mask, NULL) == 0);
	CHECK(sem_destroy(&source.read_done) == 0);
	CHECK(sem_destroy(&source.go) == 0);
	CHECK(close(pipefd[0]) == 0);
	return fails != 0;
}
#else
int main(void)
{
	return 77;
}
#endif
