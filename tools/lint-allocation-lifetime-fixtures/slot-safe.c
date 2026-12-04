/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

/* The legitimate counterparts of slot-unsafe.c: every obligation stored in
 * a slot is released, or leaves this function inside storage that
 * outlives it. */

#include "stubs.h"
void unsafe_assume_pointer_nonnull(const void *object);

struct owned_text {
	char *text withtok(heap_allocated);
};

struct owned_list {
	struct owned_text *items withtok(heap_allocated);
};

/* The caller can borrow an interior address while its allocation remains
 * in the same owning field. */
struct owned_text *borrow_second_item(struct owned_list *list)
{
	if (!list->items) return 0;
	return list->items + 1;
}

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
 * function: storing there hands the obligation to the caller. out_only:
 * the slot is initialized here, so its old contents were never owned. */
void store_through_parameter(struct owned_text *out out_only)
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
	for (i = 0; i < keep; i++) {
		free(v[i].text);
		v[i].text = 0;
	}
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
	b[0].text = 0;
	free(kept.text);
}

/* An owning out-parameter: the callee's contract owns *buf. Whether the
 * analysis inlines a call or not, what *buf held passes to the callee and
 * what it holds afterwards belongs to the caller, which returns it. */
_Noreturn void out_of_memory(void);
size_t next_chunk(char *chunk, size_t n);
static void grow_text(char **buf withtok(heap_allocated), size_t *len, size_t *cap,
                      const char *s, size_t n)
{
	size_t need = *len + n + 1;
	if (need > *cap) {
		size_t newcap = *cap ? *cap : 256;
		while (newcap < need) newcap *= 2;
		*buf = realloc(*buf, newcap);
		if (!*buf) out_of_memory();
		*cap = newcap;
	}
	unsafe_assume_pointer_nonnull(*buf);
	for (size_t i = 0; i < n; i++) (*buf)[*len + i] = s[i];
	*len += n;
	(*buf)[*len] = 0;
}

withtok(heap_allocated)
char *load_all_chunks(void)
{
	char *buf = 0;
	size_t len = 0, cap = 0, n;
	char chunk[4096];
	while ((n = next_chunk(chunk, sizeof chunk)) > 0)
		grow_text(&buf, &len, &cap, chunk, n);
	if (len == 0)
		grow_text(&buf, &len, &cap, "\n", 1);
	if (!buf) buf = malloc(1);
	return buf;
}

/* `struct S *p consume(F)`: the callee releases every owning field of *p
 * and leaves it null, inlined or not. */
struct owned_words {
	char *text withtok(heap_allocated);
	size_t n;
};
void release_words(struct owned_words *w consume(heap_allocated));
void release_words(struct owned_words *w consume(heap_allocated))
{
	free(w->text);
	w->text = 0;
	w->n = 0;
}
void release_words_opaque(struct owned_words *w consume(heap_allocated));

void words_released_by_contract(void)
{
	struct owned_words a, b;
	a.text = malloc(8);
	a.n = 0;
	b.text = malloc(8);
	b.n = 0;
	release_words(&a);
	release_words_opaque(&b);
}

/* A handle struct (no owning fields, like FILE): consume on a pointer to
 * it releases the pointer itself, not fields. */
struct handle_like { int fd; };
tokdef handle_allocated
	dynamic_storage;
withtok(handle_allocated)
struct handle_like *handle_open(void);
void handle_close(struct handle_like *h consume(handle_allocated));
int handle_round_trip(void)
{
	struct handle_like *h = handle_open();
	if (!h)
		return 0;
	handle_close(h);
	return 1;
}

/* A call that receives a pointer to one member of a struct cannot reach
 * its siblings, so an owning sibling is unchanged when the call is not
 * inlined. */
struct two_members {
	struct owned_words words;
	char *note withtok(heap_allocated);
};
void touch_words(struct owned_words *w);
void sibling_survives_member_call(struct two_members *t)
{
	touch_words(&t->words);
}

/* out_on_success, caller side: nothing to release when the call failed. */
int produce_on_success(char **p withtok(heap_allocated) out_only) out_on_success;
int free_only_on_success(void)
{
	char *s;
	if (produce_on_success(&s)) return 1;
	free(s);
	return 0;
}

/* The scanner can retain scratch storage without emitting a field. */
struct split_scratch {
	char *bytes withtok(heap_allocated);
};
int scan_field(struct split_scratch *scratch);
void clear_scratch(struct split_scratch *scratch consume(heap_allocated));
int release_inactive_scratch(void)
{
	struct split_scratch scratch = {0};
	int active = scan_field(&scratch);
	clear_scratch(&scratch);
	return active;
}

struct exchange_owner {
	char *text withtok(heap_allocated);
	size_t len, capacity;
};

struct exchange_pair { struct exchange_owner first, second; };

void observe_text(const char *);

void exchange_nested_owners(struct exchange_pair *owner)
{
	struct exchange_owner temporary;
	if (!owner->second.text) return;
	temporary = owner->first;
	owner->first = owner->second;
	owner->second = temporary;
	observe_text(owner->first.text);
	free(owner->first.text);
	owner->first.text = 0;
	free(owner->second.text);
	owner->second.text = 0;
}
