/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

#include <errno.h>
#include <stdio.h>
#include <unistd.h>

static int report(const char *name, int option)
{
	long value;

	errno = 0;
	value = sysconf(option);
	if ((value == -1 && errno) || value < -1 || value == 0) {
		fprintf(stderr, "%s: sysconf returned %ld (errno %d)\n", name, value, errno);
		return 1;
	}
	return printf("%s=%s\n", name, value > 0 ? "yes" : "no") < 0;
}

int main(void)
{
	return report("sporadic-server", _SC_SPORADIC_SERVER) ||
	       report("thread-sporadic-server", _SC_THREAD_SPORADIC_SERVER) ||
	       report("thread-cputime", _SC_THREAD_CPUTIME) ||
	       report("thread-priority-scheduling", _SC_THREAD_PRIORITY_SCHEDULING) ||
	       report("priority-scheduling", _SC_PRIORITY_SCHEDULING);
}
