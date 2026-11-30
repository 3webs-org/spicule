/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

/* A struct field `char **v elements_withtok(null_terminated, n)`: each
 * element below the sibling count n carries the token, and every store
 * into an element supplies a value that carries it. */
typedef unsigned long size_t;
#include "../../include/ownership.h"

tokdef null_terminated l_unlimited implicit_drop string_literal;
tokdef readable_elements l_unlimited implicit_drop element_extent zero_vacuous;
tokdef writable_elements l_unlimited implicit_drop element_extent zero_vacuous;

size_t field_string_length(const char *s withtok(null_terminated));
withtok(null_terminated)
char *field_string_copy(const char *s withtok(null_terminated));

struct field_words {
	char **v elements_withtok(null_terminated, n)
		withtok(readable_elements(n)) withtok(writable_elements(n));
	size_t n;
};

__attribute__((nonnull))
size_t field_words_total(const struct field_words *w)
{
	size_t i, total = 0;
	for (i = 0; i < w->n; i++)
		total += field_string_length(w->v[i]);
	return total;
}

__attribute__((nonnull))
int field_words_replace(struct field_words *w, size_t i,
                        const char *s withtok(null_terminated))
{
	char *copy withtok(null_terminated);
	if (i >= w->n)
		return 0;
	copy = field_string_copy(s);
	if (!copy)
		return 0;
	w->v[i] = copy;
	return 1;
}

/* A scalar field withtok(null_terminated): stores supply the token or
 * null, so a read carries it once the path proves the field nonnull. */
struct field_entry {
	char *name withtok(null_terminated);
};

__attribute__((nonnull))
size_t field_entry_name_length(const struct field_entry *e)
{
	if (!e->name)
		return 0;
	return field_string_length(e->name);
}

__attribute__((nonnull))
void field_entry_rename(struct field_entry *e, const char *s withtok(null_terminated))
{
	char *copy withtok(null_terminated) = field_string_copy(s);
	e->name = copy;
}

/* x ? x : "" provides the token: x is nonnull where it is chosen. */
__attribute__((nonnull))
size_t field_entry_name_or_empty(const struct field_entry *e)
{
	const char *n withtok(null_terminated) = e->name ? e->name : "";
	return field_string_length(n);
}

/* An inlined producer's null return path holds nothing to type. */
withtok(null_terminated)
static const char *field_entry_name_or_null(const struct field_entry *e)
{
	if (!e->name)
		return 0;
	return e->name;
}

__attribute__((nonnull))
size_t field_entry_maybe_name(const struct field_entry *e)
{
	const char *n withtok(null_terminated) = field_entry_name_or_null(e);
	return n ? field_string_length(n) : 0;
}

/* withtok(readable_elements(n)) on a field: elements [0, s->n) exist, so
 * the array is nonnull and long enough wherever the index is below n. */
struct counted_ints {
	int *v withtok(readable_elements(n));
	size_t n;
};

__attribute__((nonnull))
int counted_ints_sum(const struct counted_ints *c)
{
	size_t i;
	int sum = 0;
	for (i = 0; i < c->n; i++)
		sum += c->v[i];
	return sum;
}
