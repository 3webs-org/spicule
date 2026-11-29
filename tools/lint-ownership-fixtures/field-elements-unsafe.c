/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

/* Both halves of the elements_withtok struct-field contract, broken. */
typedef unsigned long size_t;
#include "../../include/ownership.h"

tokdef null_terminated l_unlimited implicit_drop string_literal;
tokdef readable_elements l_unlimited implicit_drop element_extent zero_vacuous;
tokdef writable_elements l_unlimited implicit_drop element_extent zero_vacuous;

size_t field_string_length(const char *s withtok(null_terminated));

struct field_words {
	char **v elements_withtok(null_terminated, n)
		withtok(readable_elements(n)) withtok(writable_elements(n));
	size_t n;
};

__attribute__((nonnull))
size_t field_words_read_past_count(const struct field_words *w)
{
	return field_string_length(w->v[w->n]); /* ownership-expect: pointer-null (index n is not below the count, so nothing makes v an array there) */
}

__attribute__((nonnull))
void field_words_store_unterminated(struct field_words *w, char *bytes)
{
	if (w->n == 0)
		return;
	w->v[0] = bytes; /* ownership-expect: capability-missing (stored value carries no null_terminated token) */
}
