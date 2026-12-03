/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

/* Callee side of the owning-slot contracts a caller relies on when the
 * analysis does not inline a call: each of these breaks one, and must be
 * reported in the callee itself. */
#include "stubs.h"

struct owned_box {
	char *text withtok(heap_allocated);
	size_t n;
};

/* `T **p withtok(F)`: on return *p holds a live allocation or null. */
void out_left_dangling(char **p withtok(heap_allocated))
{
	free(*p);
} /* allocation-lifetime-expect: owning slot left holding a released allocation */

void out_overwritten_without_release(char **p withtok(heap_allocated))
{
	*p = malloc(8);
} /* allocation-lifetime-expect: what the caller handed over is neither kept nor released */

/* An owning field reached through a struct pointer: the same contract. */
void field_left_dangling(struct owned_box *b)
{
	free(b->text);
} /* allocation-lifetime-expect: owning field left holding a released allocation */

void field_overwritten_without_release(struct owned_box *b)
{
	b->text = malloc(8);
} /* allocation-lifetime-expect: the field's old allocation is neither kept nor released */

/* `struct S *p consume(F)`: every owning field released, then null. */
void consume_nulls_without_release(struct owned_box *b consume(heap_allocated))
{
	b->text = 0;
} /* allocation-lifetime-expect: consumed field nulled without being released */

/* out_only: the slot is written, never taken. */
void init_releases_what_it_does_not_own(char **p withtok(heap_allocated) out_only)
{
	free(*p); /* allocation-lifetime-expect: out_only entry value is not the callee's to release */
	*p = malloc(8);
}

void init_text(char **p withtok(heap_allocated) out_only);
void caller_overwrites_live_allocation(void)
{
	char *text = malloc(8);
	init_text(&text); /* allocation-lifetime-expect: out_only call overwrites a live allocation */
	free(text);
} /* allocation-lifetime-expect: the overwritten allocation is leaked */

/* out_on_success: a failing return may not leave an allocation behind. */
int fail_with_allocation(char **p withtok(heap_allocated) out_only) out_on_success;
int fail_with_allocation(char **p withtok(heap_allocated) out_only)
{
	*p = malloc(8);
	if (!*p) return -1;
	return 1; /* allocation-lifetime-expect: out_on_success function returns failure with an allocation in an out parameter */
}

/* The same through an owning field of a struct out parameter. */
int fail_with_field_allocation(struct owned_box *b) out_on_success;
int fail_with_field_allocation(struct owned_box *b)
{
	char *m = malloc(8);
	if (!m) return -1;
	free(b->text);
	b->text = m;
	return 2; /* allocation-lifetime-expect: out_on_success function returns failure with an allocation in an out parameter */
}

/* Updating sibling metadata does not take the allocation out of the box. */
int fail_after_metadata_update(struct owned_box *b out_only) out_on_success;
int fail_after_metadata_update(struct owned_box *b out_only)
{
	b->text = malloc(8);
	if (!b->text) return -1;
	b->n = 8;
	return -1; /* allocation-lifetime-expect: out_on_success function returns failure with an allocation in an out parameter */
}
