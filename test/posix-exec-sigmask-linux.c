/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Direct exec carries the calling thread's logical mask into the next
 * image. On failure, the temporarily staged native mask must roll back.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__aarch64__)
#define SYS_rt_sigprocmask 135
#define SYS_kill 129
#elif defined(__i386__)
#define SYS_rt_sigprocmask 175
#define SYS_kill 37
#elif defined(__x86_64__)
#define SYS_rt_sigprocmask 14
#define SYS_kill 62
#endif

#define CHECK(expr) do { \
	if (!(expr)) { \
		fprintf(stderr, "FAIL %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #expr, errno); \
		return 1; \
	} \
} while (0)

extern char **environ;

/* The ABI observation is independent of libc's signal-set conversion. */
static long native_mask(const uint64_t *set, uint64_t *old)
{
	return syscall(SYS_rt_sigprocmask, (long)SIG_SETMASK, (long)set,
	               (long)old, (long)sizeof(uint64_t), 0L, 0L);
}

static int check_mask(void)
{
	sigset_t mask;

	CHECK(sigprocmask(SIG_SETMASK, NULL, &mask) == 0);
	CHECK(sigismember(&mask, SIGALRM) == 1);
	CHECK(sigismember(&mask, SIGRTMAX) == 1);
	CHECK(sigismember(&mask, SIGTERM) == 0);
	CHECK(sigismember(&mask, SIGWINCH) == 0);
	return 0;
}

static int after_exec(void)
{
	const struct timespec no_wait = {0, 0};
	siginfo_t info;
	sigset_t pending, alarm;
	uint64_t native = 0;

	CHECK(check_mask() == 0);
	CHECK(native_mask(NULL, &native) == 0 && native == 0);
	/* A signal already pending in the kernel must reach the new
	 * image's emulated pending queue with its native siginfo. */
	CHECK(sigpending(&pending) == 0 && sigismember(&pending, SIGALRM) == 1);
	CHECK(sigemptyset(&alarm) == 0 && sigaddset(&alarm, SIGALRM) == 0);
	CHECK(sigtimedwait(&alarm, &info, &no_wait) == SIGALRM);
	CHECK(info.si_signo == SIGALRM && info.si_code == SI_USER);
	CHECK(info.si_pid == getpid());
	puts("Linux exec signal mask, rollback and inherited kernel pending passed");
	return 0;
}

int main(int argc, char **argv)
{
	static const char invalid[] = "not an executable\n";
	char path[] = "./spicule-exec-mask-XXXXXX";
	char *next[] = {argv[0], "--after-exec", NULL};
	const uint64_t winch_bit = UINT64_C(1) << (SIGWINCH - 1);
	const uint64_t alarm_bit = UINT64_C(1) << (SIGALRM - 1);
	uint64_t restored = 0;
	sigset_t mask;
	int fd, rc, error;

	if (argc > 1 && !strcmp(argv[1], "--after-exec")) return after_exec();
	fd = mkstemp(path);
	CHECK(fd >= 0);
	CHECK(write(fd, invalid, sizeof invalid - 1) == sizeof invalid - 1);
	CHECK(fchmod(fd, 0700) == 0);
	CHECK(close(fd) == 0);

	CHECK(sigemptyset(&mask) == 0);
	CHECK(sigaddset(&mask, SIGALRM) == 0);
	CHECK(sigaddset(&mask, SIGRTMAX) == 0);
	CHECK(sigprocmask(SIG_SETMASK, &mask, NULL) == 0);
	CHECK(native_mask(&winch_bit, NULL) == 0);
	rc = execve(path, next, environ);
	error = errno;
	CHECK(unlink(path) == 0);
	CHECK(rc == -1 && error == ENOEXEC);
	CHECK(native_mask(NULL, &restored) == 0 && restored == winch_bit);
	CHECK(check_mask() == 0);

	CHECK(native_mask(&alarm_bit, NULL) == 0);
	CHECK(syscall(SYS_kill, (long)getpid(), (long)SIGALRM, 0L, 0L, 0L, 0L) == 0);
	execve(argv[0], next, environ);
	perror("execve");
	return 1;
}
