/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "darwin/kern.h"

/* SDK's mach_port_get_refs is linked by this observer only. */
extern __dw_kern_return_t mach_port_get_refs(__dw_mach_port_t task,
                                            __dw_mach_port_t port,
                                            unsigned right, unsigned *refs);

static __dw_mach_port_t observed_port;
static __dw_kern_return_t (*release_port)(__dw_mach_port_t, __dw_mach_port_t);

static _Noreturn void fail(const char *reason)
{
	fprintf(stderr, "Darwin thread clock send-right control: %s\n", reason);
	exit(1);
}

static unsigned send_refs(void)
{
	enum { MACH_PORT_RIGHT_SEND = 0 };
	unsigned refs = 0;

	if (mach_port_get_refs(mach_task_self_, observed_port, MACH_PORT_RIGHT_SEND, &refs))
		fail("could not read native send-right count");
	return refs;
}

static __dw_kern_return_t withhold_release(__dw_mach_port_t task, __dw_mach_port_t port)
{
	if (task == mach_task_self_ && port == observed_port) return 0;
	return release_port(task, port);
}

int main(void)
{
	struct timespec cpu;
	unsigned before;
	int result;

	observed_port = __k_mach_thread_self();
	if (!observed_port) fail("could not obtain observer's send right");
	release_port = __k_mach_port_deallocate;
	before = send_refs();

	for (int n = 0; n < 16; n++)
		if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &cpu))
			fail("thread clock query failed");
	if (send_refs() != before) fail("ordinary query changed the send-right count");

	/* Exercise the same query with its release withheld in this
	 * single-threaded process, then return the right it acquired. */
	__k_mach_port_deallocate = withhold_release;
	result = clock_gettime(CLOCK_THREAD_CPUTIME_ID, &cpu);
	__k_mach_port_deallocate = release_port;
	if (result != 0) fail("query with a withheld release failed");
	if (send_refs() != before + 1) fail("withheld release did not produce one extra send right");
	if (release_port(mach_task_self_, observed_port) || send_refs() != before)
		fail("could not restore the original send-right count");
	if (release_port(mach_task_self_, observed_port))
		fail("could not release observer's send right");

	puts("Darwin thread clock send-right control: ordinary query balanced and omitted release observed");
	return 0;
}
