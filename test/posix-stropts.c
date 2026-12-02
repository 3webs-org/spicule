/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Clause-by-clause POSIX.1-2017 audit of <stropts.h>'s ioctl()
 * (`OB XSR`) -- https://pubs.opengroup.org/onlinepubs/9699919799/functions/ioctl.html
 *
 * <stropts.h> shares the existing ioctl ABI. The STREAMS command cases
 * require a STREAMS device, while this file exercises invalid
 * descriptors for the device controls that the library supports.
 */

#include <sys/ioctl.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(cond) do { if (!(cond)) { fails++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

/* --------------------------------------------------------------------
 * ERRORS, general conditions: "[EBADF] The fildes argument is not a
 * valid open file descriptor."
 *
 * The one clause on the page that is not conditioned on `fildes`
 * referring to a STREAMS device, and therefore the one that is not
 * vacuous here.  Asserted against spicule's own ioctl(); it holds
 * (src/internal/fd.c's __fd_get() sets EBADF and src/ioctl/ioctl.c
 * returns -1 on a null result).
 * ------------------------------------------------------------------ */
static void test_ebadf(void)
{
	int n = 0;

	errno = 0;
	CHECK(ioctl(-1, FIONREAD, &n) == -1);
	CHECK(errno == EBADF);

	errno = 0;
	CHECK(ioctl(4242, FIONREAD, &n) == -1);
	CHECK(errno == EBADF);

	/* a descriptor that was open and has been closed */
	{
		int fd = open("stropts-ebadf.tmp", O_RDWR | O_CREAT | O_TRUNC, 0644);
		CHECK(fd >= 0);
		if (fd >= 0) {
			close(fd);
			errno = 0;
			CHECK(ioctl(fd, FIONREAD, &n) == -1);
			CHECK(errno == EBADF);
		}
		unlink("stropts-ebadf.tmp");
	}
}

/* --------------------------------------------------------------------
 * The STREAMS command set: I_PUSH, I_POP, I_LOOK, I_FLUSH,
 * I_FLUSHBAND, I_SETSIG, I_GETSIG, I_FIND, I_PEEK, I_SRDOPT, I_GRDOPT,
 * I_NREAD, I_FDINSERT, I_STR, I_SWROPT, I_GWROPT, I_SENDFD, I_RECVFD,
 * I_LIST, I_ATMARK, I_CKBAND, I_GETBAND, I_CANPUT, I_SETCLTIME,
 * I_GETCLTIME, I_LINK, I_UNLINK, I_PLINK, I_PUNLINK -- and every
 * per-command [EINVAL]/[ENXIO]/[EAGAIN]/[ENOSR] the page attaches to
 * them, plus the general [EINTR], [EIO], [ENOTTY], [ENXIO], [ENODEV]
 * and the "linked downstream from a multiplexer" [EINVAL].
 *
 * N/A: a scope that cannot be entered.  ioctl.html DESCRIPTION opens
 * "The ioctl() function shall perform a variety of control functions
 * on STREAMS devices" and immediately adds "For non-STREAMS devices,
 * the functions performed by this call are unspecified."  Every clause
 * below that sentence is conditioned on `fildes` referring to a
 * STREAMS device, or on a STREAM being linked downstream from a
 * multiplexer.  NT has no STREAMS subsystem: there is no STREAMS
 * driver, no way to open a device as a STREAM, and no module to push
 * onto one.  `fildes` can therefore never refer to a STREAMS device on
 * this platform, which makes those clauses vacuous rather than
 * violated -- and it puts everything spicule's ioctl() actually does
 * (FIONREAD, TIOCGWINSZ, FIONBIO on ordinary NT handles) squarely in
 * the region POSIX explicitly leaves unspecified.
 *
 * This is emphatically not the "I chose not to" case UNIMPL is for.
 * Emulating STREAMS in user space would not make ioctl.html's clauses
 * apply either: they are about the STREAM a *device driver* provides,
 * and a userspace shim over NT handles would be one more non-STREAMS
 * device.  Written as a comment rather than a fenced test because
 * there is no assertion to write: a test that cannot construct a
 * STREAMS device cannot assert anything about one, even fenced.
 * ------------------------------------------------------------------ */

int main(void)
{
	test_ebadf();

	if (fails) { printf("posix-stropts: failures: %d\n", fails); return 1; }
	printf("posix-stropts: all ok\n");
	return 0;
}
