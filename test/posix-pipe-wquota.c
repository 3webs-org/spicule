/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * select()/poll() must not report a FULL pipe as writable.
 *
 * pipe() makes its read end the NT server and its write end the client.
 * WriteQuotaAvailable on the client reports the 65536-byte write quota
 * minus the bytes buffered in that direction. Calibrate select() and
 * poll() on the fresh pipe, fill the entire quota through write(), and
 * check that draining half restores writability.
 *
 * Windows Server 2025 build 26100 and the pinned Wine build report
 * queued-byte accounting. Wine 9.0 reports zero, and Wine 10.x reports
 * the full quota even with queued bytes. Wine CI declares
 * capability.pipe_write_quota=yes to run the full-pipe assertions.
 */
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <poll.h>
#include <sys/select.h>

/* The quota src/unistd/pipe.c asks for, on both directions. */
#define REQUESTED_QUOTA 65536

static int fails;
#define CHECK(cond) do { \
	if (!(cond)) { fails++; printf("FAIL: %s (line %d)\n", #cond, __LINE__); } \
} while (0)

/* ---------------------------------------------------------------- */
/* ASSERTIONS: the public contract, through pipe()/select()/poll().  */
/* ---------------------------------------------------------------- */

/* Is fd reported writable by select() with a zero timeout? */
static int sel_writable(int fd)
{
	fd_set w;
	struct timeval tv;
	int r;

	FD_ZERO(&w);
	FD_SET(fd, &w);
	tv.tv_sec = 0; tv.tv_usec = 0;
	r = select(fd + 1, 0, &w, 0, &tv);
	if (r < 0) { fails++; printf("FAIL: select errno %d\n", errno); return -1; }
	return FD_ISSET(fd, &w) ? 1 : 0;
}

/* Same question through poll(). */
static int poll_writable(int fd)
{
	struct pollfd p;
	int r;

	p.fd = fd; p.events = POLLOUT; p.revents = 0;
	r = poll(&p, 1, 0);
	if (r < 0) { fails++; printf("FAIL: poll errno %d\n", errno); return -1; }
	return (p.revents & POLLOUT) ? 1 : 0;
}

static void assertions(void)
{
	int fd[2];
	char buf[4096];
	long total = 0;
	int sw, pw;

	memset(buf, 'x', sizeof buf);

	if (pipe(fd) != 0) { fails++; printf("FAIL: pipe errno %d\n", errno); return; }

	/* POSITIVE CONTROL, first and non-negotiable.  A fresh pipe has its
	 * whole write direction free and MUST report writable.  Without
	 * this passing, a later "not writable" would be indistinguishable
	 * from a probe that never worked at all -- which is the exact
	 * confusion (a zero that meant the wrong thing) this whole test
	 * exists to settle. */
	sw = sel_writable(fd[1]);
	pw = poll_writable(fd[1]);
	printf("control  fresh pipe: select=%d poll=%d (both must be 1)\n", sw, pw);
	CHECK(sw == 1);
	CHECK(pw == 1);

	/* Fill it.  Nothing reads, so the bytes stay buffered.  The loop is
	 * bounded by the requested quota and stops the moment the pipe
	 * stops reporting writable, so it cannot block on a full pipe even
	 * if the quota were honoured at some other size. */
	while (total < REQUESTED_QUOTA && sel_writable(fd[1]) == 1) {
		long room = REQUESTED_QUOTA - total;
		ssize_t n = write(fd[1], buf, (size_t)(room < (long)sizeof buf ? room : (long)sizeof buf));
		if (n <= 0) { printf("note: write stopped, n=%ld errno=%d\n", (long)n, errno); break; }
		total += n;
	}
	printf("filled   %ld bytes of a %d-byte requested quota\n", total, REQUESTED_QUOTA);
	/* If this fails the pipe never actually filled and everything after
	 * it is vacuous. */
	CHECK(total == REQUESTED_QUOTA);

	/* THE REGRESSION.  A full pipe must NOT be reported writable: a
	 * write() on it would block, which is exactly what select() exists
	 * to let a caller avoid. */
	sw = sel_writable(fd[1]);
	pw = poll_writable(fd[1]);
	printf("full     pipe: select=%d poll=%d (both must be 0)\n", sw, pw);
	CHECK(sw == 0);
	CHECK(pw == 0);

	/* Drain half.  Writability must come back -- an implementation that
	 * simply answered "never writable" would pass the cell above and
	 * fail this one. */
	{
		long drained = 0;
		while (drained < REQUESTED_QUOTA / 2) {
			ssize_t n = read(fd[0], buf, sizeof buf);
			if (n <= 0) break;
			drained += n;
		}
		printf("drained  %ld bytes\n", drained);
		CHECK(drained > 0);
	}
	sw = sel_writable(fd[1]);
	pw = poll_writable(fd[1]);
	printf("drained  pipe: select=%d poll=%d (both must be 1)\n", sw, pw);
	CHECK(sw == 1);
	CHECK(pw == 1);

	close(fd[0]);
	close(fd[1]);
}

int main(void)
{
	assertions();
	if (fails) { printf("FAILURES: %d\n", fails); return 1; }
	printf("PASS\n");
	return 0;
}
