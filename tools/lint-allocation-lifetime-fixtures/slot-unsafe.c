/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

/* Storing an allocation into an owning slot moves the obligation; it does
 * not end it. These are the shapes the fuzzers found getting past a
 * checker that forgot an allocation once it was stored. */

#include "stubs.h"

struct owned_text {
	char *text withtok(heap_allocated);
};

char *return_detached_text(struct owned_text *owner)
{
	char *text = owner->text;
	if (!text) return 0;
	owner->text = 0;
	return text; /* allocation-lifetime-expect: ownership is not declared on this return */
}

/* src/util/sort.c's old -u pass: an element copied into another slot
 * still holds the same allocation, so releasing both slots frees it
 * twice. */
void release_copied_slot(void)
{
	struct owned_text slots[2];
	slots[0].text = malloc(8);
	slots[1] = slots[0];
	free(slots[0].text); /* allocation-lifetime-expect: read of a moved-out owner */
	free(slots[1].text); /* allocation-lifetime-expect: double release through a copied slot */
}

/* src/util/patch.c's old parse_ed_cmd(): the callee fills its caller's
 * local through an out-parameter and reports failure; the caller returns
 * on that failure without releasing what its own local now owns. */
static int fill_owned(struct owned_text *t, int fail)
{
	t->text = malloc(8);
	if (fail)
		return 0;
	return 1;
}

void abandon_filled_local(int fail)
{
	struct owned_text t;
	if (!fill_owned(&t, fail))
		return; /* allocation-lifetime-expect: caller-local slot abandoned on failure */
	free(t.text);
}

/* The same obligation with no callee: a local slot is only storage. */
void abandon_local_slot(void)
{
	struct owned_text t;
	t.text = malloc(8);
} /* allocation-lifetime-expect: local slot dropped at exit */

struct filled_words {
	char **items withtok(heap_allocated);
};

static void fill_words(struct filled_words *out)
{
	out->items = malloc(8);
}

/* safe.c used to record this as the checker's boundary: a callee filling
 * its caller's local through an out-parameter, and the caller never
 * releasing it. The obligation now lands in the caller's frame. */
void forget_filled_words(void)
{
	struct filled_words wv;
	fill_words(&wv);
	(void)wv;
} /* allocation-lifetime-expect: out-parameter-filled local never released */

/* src/util/sort.c's old -u pass with symbolic indices: compacting an
 * array of owners in place leaves each moved-from slot still naming the
 * allocation its copy now owns, so releasing every slot reads moved-out
 * owners. A copy of an owning struct is a move; its source must be
 * cleared before it is read again. */
void compact_without_clearing(struct owned_text *v, size_t n, int (*same)(size_t, size_t))
{
	size_t keep = 0, i;
	for (i = 0; i < n; i++) {
		if (keep > 0 && same(keep - 1, i))
			continue;
		v[keep++] = v[i];
	}
	for (i = 0; i < n; i++)
		free(v[i].text); /* allocation-lifetime-expect: read of a moved-out owner */
} /* allocation-lifetime-expect: the caller's slots are left holding released allocations */

/* Two pointer parameters may name the same array: a move out through one
 * and a release through the other is the same double release when they
 * do. Nothing on this path proves a != b. */
void move_through_one_name_release_through_another(struct owned_text *a,
                                                   struct owned_text *b)
{
	struct owned_text kept;
	kept = a[0];
	free(b[0].text); /* allocation-lifetime-expect: read of a possibly moved-out owner through another pointer */
	free(kept.text);
} /* allocation-lifetime-expect: b[0] is left holding a released allocation */

void stash_slots(struct owned_text *slots);
struct owned_text *fetch_slots(void);

/* A local whose address escaped can come back as a pointer of unknown
 * origin: a move out of the local and a release through that pointer may
 * be the same double release. */
void move_out_of_escaped_local(void)
{
	struct owned_text slots[1];
	struct owned_text kept;
	struct owned_text *again;
	slots[0].text = malloc(8);
	stash_slots(slots);
	again = fetch_slots();
	kept = slots[0];
	free(again[0].text); /* allocation-lifetime-expect: read of a possibly moved-out owner through an escaped address */
	free(kept.text);
}

/* What an owning out-parameter hands back belongs to the caller, inlined
 * or not: dropping it is a leak. */
void fill_owned_text(char **out withtok(heap_allocated));
void drop_out_parameter_result(void)
{
	char *text = 0;
	fill_owned_text(&text);
} /* allocation-lifetime-expect: out-parameter result dropped */

/* The struct consume contract checked from both sides. */
struct owned_words {
	char *text withtok(heap_allocated);
	size_t n;
};
void release_words_opaque(struct owned_words *w consume(heap_allocated));

void release_words_but_keep_pointer(struct owned_words *w consume(heap_allocated))
{
	free(w->text);
} /* allocation-lifetime-expect: consume leaves an owning field non-null */

void free_after_consume(void)
{
	struct owned_words w;
	char *alias;
	w.text = malloc(8);
	w.n = 0;
	alias = w.text;
	release_words_opaque(&w);
	free(alias); /* allocation-lifetime-expect: released by the consume contract already */
} /* allocation-lifetime-expect: follow-on of the double release above */

/* out_on_success, caller side: the success path still owes a release. */
int produce_on_success(char **p withtok(heap_allocated) out_only) out_on_success;
int keep_on_success(void)
{
	char *s;
	if (produce_on_success(&s)) return 1;
	return 0; /* allocation-lifetime-expect: dynamic allocation is not freed before function exit */
}

/* The scanner can retain scratch storage without emitting a field. */
struct split_scratch {
	char *bytes withtok(heap_allocated);
};
int scan_field(struct split_scratch *scratch);
void clear_scratch(struct split_scratch *scratch consume(heap_allocated));
int leak_inactive_scratch(void)
{
	struct split_scratch scratch = {0};
	int active = scan_field(&scratch);
	if (active) clear_scratch(&scratch);
	return active; /* allocation-lifetime-expect: inactive scan may still own scratch storage */
}

struct exchange_owner {
	char *text withtok(heap_allocated);
	size_t len, capacity;
};

struct exchange_pair { struct exchange_owner first, second; };

void observe_text(const char *);

void read_moved_exchange_temporary(struct exchange_pair *owner)
{
	struct exchange_owner temporary;
	if (!owner->second.text) return;
	temporary = owner->first;
	owner->first = owner->second;
	owner->second = temporary;
	observe_text(temporary.text); /* allocation-lifetime-expect: read of a moved-out owner */
	free(owner->first.text);
	owner->first.text = 0;
	free(owner->second.text);
	owner->second.text = 0;
}
