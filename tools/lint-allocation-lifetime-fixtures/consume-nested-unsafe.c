/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

/* An outer struct consumer that releases its own field but forgets the
 * nested struct's owning field. */
#include "stubs.h"
struct lines { char **v withtok(heap_allocated); size_t n, cap; };
struct macro { char *name withtok(heap_allocated); struct lines body; };
void macro_free_forgets_body(struct macro *m consume(heap_allocated))
{
	free(m->name);
	m->name = 0;
} /* allocation-lifetime-expect: nested owning field body.v neither released nor nulled */
