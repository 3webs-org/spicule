/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

/* The legitimate counterparts of slot-unsafe.c: every obligation stored in
 * a slot is released, or leaves this function inside storage that
 * outlives it. */

#include "stubs.h"

struct owned_text {
	char *text withtok(heap_allocated);
};

struct owned_list {
	struct owned_text *items withtok(heap_allocated);
};

/* Released through the slot it was stored in. */
void release_local_slot(void)
{
	struct owned_text t;
	t.text = malloc(8);
	free(t.text);
}

/* A slot copied elsewhere and then cleared is released exactly once. */
void release_moved_slot(void)
{
	struct owned_text slots[2];
	slots[0].text = malloc(8);
	slots[1] = slots[0];
	slots[0].text = 0;
	free(slots[1].text);
	free(slots[0].text);
}

static int fill_owned(struct owned_text *t, int fail)
{
	t->text = malloc(8);
	if (fail) {
		free(t->text);
		return 0;
	}
	return 1;
}

/* The filled local is released on the success path; the callee cleans up
 * its own failure. */
void use_filled_local(int fail)
{
	struct owned_text t;
	if (!fill_owned(&t, fail))
		return;
	free(t.text);
}

/* A caller's slot reached only through a parameter outlives this
 * function: storing there hands the obligation to the caller. */
void store_through_parameter(struct owned_text *out)
{
	out->text = malloc(8);
}

/* A local filled and then copied into storage that outlives the function
 * (here, the caller's list) passes its obligation on with the copy. */
void move_local_into_parameter(struct owned_list *list)
{
	struct owned_text t;
	t.text = malloc(8);
	list->items[0] = t;
}

/* The same compaction with every moved-from slot cleared, and dropped
 * duplicates released where they are dropped: each owner is read once. */
void compact_with_clearing(struct owned_text *v, size_t n, int (*same)(size_t, size_t))
{
	size_t keep = 0, i;
	for (i = 0; i < n; i++) {
		if (keep > 0 && same(keep - 1, i)) {
			free(v[i].text);
			v[i].text = 0;
			continue;
		}
		if (keep != i) {
			v[keep] = v[i];
			v[i].text = 0;
		}
		keep++;
	}
	for (i = 0; i < keep; i++)
		free(v[i].text);
}

/* The same shape once the path has proved the two names differ. */
void move_through_one_name_release_through_another_distinct(
	struct owned_text *a, struct owned_text *b)
{
	struct owned_text kept;
	if (a == b)
		return;
	kept = a[0];
	a[0].text = 0;
	free(b[0].text);
	free(kept.text);
}
