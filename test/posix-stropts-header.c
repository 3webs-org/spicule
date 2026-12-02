/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

#include <stropts.h>
#include <sys/ioctl.h>
#include <errno.h>
#include <stdio.h>
#include <unistd.h>
#include "test-policy.h"

static int fails;
#define CHECK(cond) do { if (!(cond)) { fails++; \
	printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

#if SPICULE_TEST(PASS, posix_stropts_stropts_header_exists)
static void test_stropts_descriptors(void)
{
	struct strbuf data = {0};
	int fd[2], band = 0, flags = 0;
	int result = pipe(fd);

	CHECK(result == 0);
	if (result != 0) return;
	CHECK(isastream(fd[0]) == 0);
	CHECK(isastream(-1) == -1 && errno == EBADF);
	CHECK(ioctl(-1, I_NREAD) == -1 && errno == EBADF);
	CHECK(getmsg(fd[0], 0, &data, &flags) == -1 && errno == ENOSTR);
	CHECK(getpmsg(fd[0], 0, &data, &band, &flags) == -1 && errno == ENOSTR);
	CHECK(putmsg(fd[1], 0, &data, 0) == -1 && errno == ENOSTR);
	CHECK(putpmsg(fd[1], 0, &data, 0, MSG_BAND) == -1 && errno == ENOSTR);
	CHECK(getmsg(-1, 0, &data, &flags) == -1 && errno == EBADF);
	CHECK(fattach(fd[0], ".") == -1 && errno == EINVAL);
	CHECK(fattach(-1, ".") == -1 && errno == EBADF);
	CHECK(fdetach(".") == -1 && errno == EINVAL);
	CHECK(fdetach("") == -1 && errno == ENOENT);
	CHECK(close(fd[0]) == 0);
	CHECK(close(fd[1]) == 0);
}
#endif

int main(void)
{
	return fails != 0;
}
