/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

/* consume(F) through nested structs and array elements: a consumer of an
 * outer struct releases nested owning fields by calling the inner
 * consumer, element by element. */
#include "stubs.h"
struct lines { char **v withtok(heap_allocated); size_t n, cap; };
static void lines_free(struct lines *l consume(heap_allocated))
{
	size_t i;
	for (i = 0; i < l->n; i++) free(l->v[i]);
	free(l->v);
	l->v = 0; l->n = l->cap = 0;
}
struct macro { char *name withtok(heap_allocated); struct lines body; };
static void macro_free(struct macro *m consume(heap_allocated))
{
	free(m->name);
	m->name = 0;
	lines_free(&m->body);
}
struct table { struct macro *v withtok(heap_allocated); size_t n, cap; };
void table_free(struct table *t consume(heap_allocated))
{
	size_t i;
	for (i = 0; i < t->n; i++) macro_free(&t->v[i]);
	free(t->v);
	t->v = 0; t->n = t->cap = 0;
}

/* A consume function that accepts NULL, as wordfree() does: the null path
 * has nothing to release. */
void macro_free_nullable(struct macro *m consume(heap_allocated));
void macro_free_nullable(struct macro *m consume(heap_allocated))
{
	size_t i;
	if (!m) return;
	free(m->name);
	m->name = 0;
	for (i = 0; i < m->body.n; i++) free(m->body.v[i]);
	free(m->body.v);
	m->body.v = 0;
}
