/* SPDX-FileCopyrightText: (C) 2026 Gavin John */
/* SPDX-License-Identifier: GPL-3.0-or-later */

#include <pthread.h>

static unsigned char stack[65536];

int exact_stack_span(pthread_attr_t *attributes)
{
	return pthread_attr_setstack(attributes, stack, sizeof stack);
}

int excessive_stack_span(pthread_attr_t *attributes)
{
	return pthread_attr_setstack(attributes, stack, sizeof stack + 1); /* memory-contract-expect */
}
