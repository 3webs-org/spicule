/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include <string.h>
#include <errno.h>
#include "libc.h"


int strerror_r(int err, char *buf withtok(writable_span(buflen)),
	size_t buflen)
{
	const char *msg = __strerror_msg(err);
	size_t l = strlen(msg);
	if (!buf) return ERANGE;
	if (l >= buflen) {
		if (buflen) {
			memmove(buf, msg, buflen-1);
			buf[buflen-1] = 0;
		}
		return ERANGE;
	}
	memmove(buf, msg, l+1);
	return 0;
}
