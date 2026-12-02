/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

#include <errno.h>
#include <stropts.h>
#include <sys/stat.h>
#include "libc.h"

/* No supported backend creates STREAMS descriptors. Keep bad descriptors
 * distinct from valid descriptors that cannot carry STREAMS messages. */
int isastream(int fd)
{
	return __fd_get(fd) ? 0 : -1;
}

static int reject_stream_operation(int fd)
{
	if (__fd_get(fd)) errno = ENOSTR;
	return -1;
}

int getmsg(int fd, struct strbuf *__restrict control, struct strbuf *__restrict data,
	    int *__restrict flags)
{
	(void)control;
	(void)data;
	(void)flags;
	return reject_stream_operation(fd);
}

int getpmsg(int fd, struct strbuf *__restrict control, struct strbuf *__restrict data,
	     int *__restrict band, int *__restrict flags)
{
	(void)control;
	(void)data;
	(void)band;
	(void)flags;
	return reject_stream_operation(fd);
}

int putmsg(int fd, const struct strbuf *control, const struct strbuf *data, int flags)
{
	(void)control;
	(void)data;
	(void)flags;
	return reject_stream_operation(fd);
}

int putpmsg(int fd, const struct strbuf *control, const struct strbuf *data, int band, int flags)
{
	(void)control;
	(void)data;
	(void)band;
	(void)flags;
	return reject_stream_operation(fd);
}

int fattach(int fd, const char *path)
{
	(void)path;
	if (__fd_get(fd)) errno = EINVAL;
	return -1;
}

int fdetach(const char *path)
{
	struct stat st;
	if (stat(path, &st) == 0) errno = EINVAL;
	return -1;
}
