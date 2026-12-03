/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

#ifdef __linux__
#include <errno.h>
#include <fenv.h>
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static __thread int initialized = 17;
static __thread int zeroed;
static volatile sig_atomic_t seen;

static void mark_signal(int signal_number)
{
	seen = signal_number;
}

static void *thread_main(void *arg)
{
	if (initialized != 17 || zeroed != 0) return NULL;
	initialized = 21;
	zeroed = 2;
	errno = EINVAL;
	return arg;
}

int main(void)
{
	struct sigaction act = {0};
	struct timespec now;
	struct stat st;
	pthread_t thread;
	jmp_buf jump;
	char path[] = "/tmp/spicule-linux-abi-XXXXXX";
	char oldpath[sizeof path + 2];
	char newpath[sizeof path + 2];
	void *result;
	pid_t child;
	int fd, status, thread_result;

	alarm(15);
	if (initialized != 17 || zeroed != 0) return 1;
	initialized = 20;
	zeroed = 1;
	errno = EDOM;
	if (pthread_create(&thread, NULL, thread_main, &thread_result)) return 2;
	if (pthread_join(thread, &result) || result != &thread_result) return 3;
	if (initialized != 20 || zeroed != 1 || errno != EDOM) return 4;
	if (clock_gettime(CLOCK_MONOTONIC, &now) || now.tv_nsec < 0 ||
	    now.tv_nsec >= 1000000000) return 5;

	act.sa_handler = mark_signal;
	if (sigemptyset(&act.sa_mask) || sigaction(SIGUSR1, &act, NULL) ||
	    raise(SIGUSR1) || seen != SIGUSR1) return 6;
	seen = 0;
	if (kill(getpid(), SIGUSR1) || seen != SIGUSR1) return 6;
	switch (setjmp(jump)) {
	case 0: longjmp(jump, 7);
	case 7: break;
	default: return 7;
	}
	if (feclearexcept(FE_ALL_EXCEPT) || feraiseexcept(FE_INVALID) ||
	    fetestexcept(FE_ALL_EXCEPT) != FE_INVALID ||
	    fesetround(FE_UPWARD) || fegetround() != FE_UPWARD ||
	    fesetenv(FE_DFL_ENV)) return 8;

	if (!mkdtemp(path)) return 9;
	snprintf(oldpath, sizeof oldpath, "%s/a", path);
	snprintf(newpath, sizeof newpath, "%s/b", path);
	fd = open(oldpath, O_WRONLY | O_CREAT | O_EXCL, 0600);
	if (fd < 0 || write(fd, "abc", 3) != 3 || fstat(fd, &st) ||
	    st.st_size != 3 || close(fd) || rename(oldpath, newpath) ||
	    stat(newpath, &st) || st.st_size != 3 ||
	    unlink(newpath) || rmdir(path)) return 10;

	child = fork();
	if (child == 0) _exit(initialized != 20 || zeroed != 1);
	if (child < 0 || waitpid(child, &status, 0) != child ||
	    !WIFEXITED(status) || WEXITSTATUS(status)) return 11;
	puts("Linux process, signal, file and thread ABI passed");
	return 0;
}
#else
int main(void)
{
	return 0;
}
#endif
