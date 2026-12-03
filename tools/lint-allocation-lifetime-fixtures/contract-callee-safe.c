/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

/* The callee-side owning-slot contracts, kept. */
#include "stubs.h"

struct owned_box {
	char *text withtok(heap_allocated);
	size_t n;
};

void out_replaced(char **p withtok(heap_allocated))
{
	char *fresh = malloc(8);
	if (!fresh)
		return;
	free(*p);
	*p = fresh;
}

void out_released_and_cleared(char **p withtok(heap_allocated))
{
	free(*p);
	*p = 0;
}

void out_untouched(char **p withtok(heap_allocated))
{
	(void)p;
}

void field_replaced(struct owned_box *b)
{
	char *fresh = malloc(8);
	if (!fresh)
		return;
	free(b->text);
	b->text = fresh;
}

void field_read_only(struct owned_box *b)
{
	b->n = 0;
}

void consume_releases(struct owned_box *b consume(heap_allocated))
{
	free(b->text);
	b->text = 0;
}

/* out_only initializers: uninitialized storage in, an owned value out. */
void init_box(struct owned_box *b out_only)
{
	b->text = malloc(8);
	b->n = 0;
}

void init_text(char **p withtok(heap_allocated) out_only)
{
	*p = malloc(8);
}

void caller_of_initializers(void)
{
	struct owned_box box;
	char *text;
	init_box(&box);
	init_text(&text);
	free(box.text);
	free(text);
}

/* out_on_success: allocate, and hand the block over only on success. */
int fill_on_success(char **p withtok(heap_allocated) out_only) out_on_success;
int fill_on_success(char **p withtok(heap_allocated) out_only)
{
	char *m = malloc(8);
	if (!m) return -1;
	*p = m;
	return 0;
}

/* An out-of-line consume clears its modeled owning field on failure. */
void release_box(struct owned_box *b consume(heap_allocated));
int fail_after_box_cleanup(struct owned_box *b out_only) out_on_success;
int fail_after_box_cleanup(struct owned_box *b out_only)
{
	b->text = malloc(8);
	if (!b->text) return -1;
	release_box(b);
	return -1;
}
