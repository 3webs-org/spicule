/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * fork() and waitpid() must leave every descriptor naming the object it
 * named before. Two ways that broke, both checked through fstat(), which
 * asks the kernel about the descriptor rather than the library's table:
 *
 *  - fork.c re-duplicated every descriptor around the clone (the NT
 *    backend's handle-inheritance step), which on a POSIX kernel moved
 *    each slot onto a new kernel descriptor: in the child, fstat() on a
 *    pipe's slot reported some other object.
 *  - Reaping a child released its process handle with the descriptor
 *    close, and a POSIX backend's process handle is the pid, so the reap
 *    closed descriptor pid - 1. That only shows when the child's pid is
 *    below the descriptor table's size, as in a container's PID
 *    namespace; the check runs whenever the pid allows it.
 */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>

static int fails;
#define CHECK(cond) do { if (!(cond)) { fails++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

static int same_object(int fd, const struct stat *want)
{
	struct stat st;
	return fstat(fd, &st) == 0 && st.st_ino == want->st_ino && st.st_dev == want->st_dev;
}

static void test_child_keeps_descriptors(void)
{
	int p[2], st = -1;
	struct stat rd, wr;
	char c = 0;
	pid_t pid;
	CHECK(pipe(p) == 0);
	CHECK(fstat(p[0], &rd) == 0);
	CHECK(fstat(p[1], &wr) == 0);
	fflush(stdout);
	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		int bad = !same_object(p[0], &rd) | (!same_object(p[1], &wr) << 1);
		c = (char)('0' + bad);
		_exit(write(p[1], &c, 1) == 1 ? bad : 9);
	}
	/* Closed before reading: a child that dies before writing then
	 * shows up as end-of-file and its exit status, not as a hang. */
	close(p[1]);
	CHECK(read(p[0], &c, 1) == 1);
	CHECK(c == '0');
	CHECK(waitpid(pid, &st, 0) == pid);
	if (!(WIFEXITED(st) && WEXITSTATUS(st) == 0))
		printf("child status %#x, sent '%c'\n", (unsigned)st, c ? c : '-');
	CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
	close(p[0]);
}

/* The close this guards against happened when waitpid() released the
 * child's process handle, not when the child exited, so the child can
 * exit at once: the parent places a descriptor at pid - 1 and only then
 * reaps. A fresh PID namespace hands out 2, 3, ...; children are forked
 * and reaped until pid - 1 is past the standard descriptors and this
 * test's own. */
static void test_reap_keeps_descriptors(void)
{
	int probe, target = -1, st = -1, tries;
	struct stat want;
	pid_t pid = -1;
	probe = open("/dev/null", O_RDONLY);
	CHECK(probe >= 0);
	CHECK(fstat(probe, &want) == 0);
	for (tries = 0; tries < 8; tries++) {
		fflush(stdout);
		pid = fork();
		CHECK(pid >= 0);
		if (pid < 0) break;
		if (pid == 0) _exit(0);
		target = (int)pid - 1;
		if (pid > 8) break;
		CHECK(waitpid(pid, &st, 0) == pid);
		pid = -1;
	}
	if (pid < 0) { close(probe); return; }
	if (target > 2 && target < 1024 && target != probe && fcntl(target, F_GETFD) < 0) {
		CHECK(dup2(probe, target) == target);
	} else {
		printf("reap check: child pid %d is out of reach, pid-sized descriptor not tested\n", (int)pid);
		target = -1;
	}
	CHECK(waitpid(pid, &st, 0) == pid);
	CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
	if (target >= 0) {
		CHECK(same_object(target, &want));
		close(target);
	}
	CHECK(same_object(probe, &want));
	close(probe);
}

int main(void)
{
	test_child_keeps_descriptors();
	test_reap_keeps_descriptors();
	printf("%s\n", fails ? "fork-fds: FAIL" : "fork-fds: PASS");
	return fails != 0;
}
