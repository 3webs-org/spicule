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

/* Releasing the field does not discharge the struct's own allocation. */
tokdef leaked_record_allocated
	dynamic_storage
	implemented_by(heap_allocated);
struct leaked_record { void *field withtok(heap_allocated); };
void leaked_record_free(struct leaked_record *record
	consume(leaked_record_allocated) consume_allocation)
{
	if (!record) return;
	free(record->field);
	record->field = 0;
} /* allocation-lifetime-expect: struct allocation was not released */
