/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

#include "allocator-fixture.h"

long getline(char **, size_t *, void *);

int nullable_pointer(int *pointer)
{
	return *pointer; /* ownership-expect: pointer-null */
}

int out_of_bounds(void)
{
	int values[2] = {1, 2};
	return values[2]; /* ownership-expect: pointer-extent */
}

int misaligned(void)
{
	char storage[sizeof(int) + 1];
	int *pointer = (int *)(void *)(storage + 1);
	return *pointer; /* ownership-expect: pointer-alignment */
}

int consumed_storage(void)
{
	int *pointer = malloc(sizeof *pointer);
	if (!pointer)
		return 0;
	free(pointer);
	return *pointer; /* ownership-expect: pointer-consumed */
}

/* `nonnull(1)` covers only the first parameter; the second is exactly as
 * unguarded as nullable_pointer above and must still be flagged --
 * checkBeginFunction (OwnershipChecker.cpp) must not over-generalize a
 * single-argument nonnull attribute into trusting every pointer
 * parameter of the function. */
int nonnull_attribute_does_not_cover_every_param(int *checked, int *unchecked)
    __attribute__((nonnull(1)));
int nonnull_attribute_does_not_cover_every_param(int *checked, int *unchecked)
{
	(void)*checked;
	return *unchecked; /* ownership-expect: pointer-null */
}

/* OwnershipChecker::allocationSizeInBytes gives __malloc's own result a
 * real tracked extent (see pointer-safe.c's heap_allocation_extent_is_
 * trusted), and ValidPointerChecker's fixed-offset leniency in the real-
 * extent branch is deliberately asymmetric: it only trusts a fixed
 * offset when the real extent leaves sufficiency merely UNPROVEN, never
 * when the real extent makes sufficiency PROVABLY IMPOSSIBLE. Here the
 * allocation is 4 bytes (sizeof(int)) and `b` sits at a fixed offset of
 * 4 bytes into an 8-byte struct -- a genuinely too-small allocation,
 * concretely resolvable, that must still be caught through the exact
 * same fixed-offset path the leniency above exists for. */
struct pair { int a; int b; };

int too_small_heap_allocation_via_fixed_offset(void)
{
	struct pair *p = __malloc(sizeof(int));
	if (!p) return 0;
	return p->b; /* ownership-expect: pointer-extent */
}

/* The getline summary is conditional on a nonnegative return.  Its failure
 * branch must retain the original, possibly-null output pointer rather than
 * leaking the success branch's nonnull fact across both outcomes. */
int failed_line_input_does_not_validate_the_buffer(void *stream)
    __attribute__((nonnull(1)));
int failed_line_input_does_not_validate_the_buffer(void *stream)
{
	char *line = 0;
	size_t capacity = 0;
	long length = getline(&line, &capacity, stream);
	if (length >= 0)
		return 0;
	return *line; /* ownership-expect: pointer-null */
}

/* The adversarial twin of pointer-safe.c's doubled_extent_via_
 * multiplication_index: the terminator is written one byte PAST the
 * doubled extent (`2 * n + 1` against an allocation of only `n + n + 1`
 * bytes, i.e. valid indices 0..2n), a genuinely out-of-bounds access.
 * Both the ad hoc prover and the new z3ExtentProvenInBounds fallback
 * must still report this -- the fallback proving a real, different
 * shape (the sibling fixture) must never loosen this one: Z3 correctly
 * finds a counterexample (any n) rather than proving sufficiency. */
char *doubled_extent_off_by_one_via_multiplication_index(size_t n)
{
	char *d = __malloc(n + n + 1);
	if (!d) return 0;
	d[2 * n + 1] = 0; /* ownership-expect: pointer-extent-z3 */
	return d;
}

/* The adversarial twin of pointer-safe.c's linear_combination_extent_
 * cancels: same allocation, but the write leaves a real (unsigned,
 * exact-arithmetic-only) margin -- l2 is a genuine leftover term, never
 * referenced by the index at all -- rather than the sibling's exact
 * match. linearExtentProvenInBounds() used to trust this shape
 * unconditionally (any unsigned leftover term with a positive net
 * coefficient), but it is not actually safe: with l1 == SIZE_MAX - 1 and
 * l2 == 0, `l1 + l2 + 2` (the real malloc() argument) wraps to 0 -- a
 * genuine 0-byte allocation -- while the index `l1` itself does not
 * wrap, so the write lands far out-of-bounds. Both the ad hoc prover
 * (now correctly declining to trust an unbounded leftover term) and
 * z3ExtentProvenInBounds (which finds exactly that counterexample) must
 * still report this. */
char *linear_combination_extent_leftover_term_not_provably_bounded(size_t l1,
                                                                   size_t l2)
{
	char *s = __malloc(l1 + l2 + 2);
	if (!s) return 0;
	s[l1] = '='; /* ownership-expect: pointer-extent-z3 */
	return s;
}

/* The adversarial twin of pointer-safe.c's element_width_is_peeled: same
 * shape, but the write is one element short of the full extent (`ne[n]`
 * rather than `ne[n + 1]`) -- a real margin through the element-width
 * peel, not an exact match. Deliberately __malloc(), not realloc(): a
 * plain realloc() call here would let Clang's OWN built-in realloc
 * summary establish that a successful call's real size argument is
 * nonzero, which happens to rule out the exact single wraparound point
 * this counterexample needs (`sizeof(char *) * (n + 2) == 0`) -- a real,
 * legitimate proof, but one that says nothing about __malloc(), this
 * project's own allocator family, which carries no such built-in
 * assumption (see OwnershipChecker::allocationSizeInBytes). At n == 2^61
 * - 2, `sizeof(char *) * (n + 2)` (the real __malloc() argument, in
 * bytes) wraps to 0 while `n * sizeof(char *)` (the write's own byte
 * offset) does not, so the write lands far out-of-bounds -- the
 * identical wraparound-margin risk as linear_combination_extent_
 * leftover_term_not_provably_bounded above, reached through a real
 * multiplication instead of pure addition. */
char **element_width_leftover_margin_not_provably_bounded(size_t n, char *s)
{
	char **ne = __malloc(sizeof(char *) * (n + 2));
	if (!ne) return 0;
	ne[n] = s; /* ownership-expect: pointer-extent-z3 */
	return ne;
}

/* The adversarial twin of pointer-safe.c's struct_field_array_element_
 * nonnull_axiom_is_trusted: the identical struct argv_slice shape and
 * the identical fixed-offset element read, with the
 * unsafe_assume_pointer_nonnull() call removed. This is the other half of
 * that fixture's own proof obligation -- confirming the new axiom did
 * not accidentally widen ValidPointerChecker::checkPointerExpression's
 * proof for every struct-field array read regardless of whether the
 * axiom was actually invoked, only for the one exact call this checker
 * now recognizes by name (see ValidPointerChecker::isPointerNonNullAxiom
 * in OwnershipChecker.cpp). */
struct argv_slice2 { char **v; size_t i; };

char *struct_field_array_element_is_flagged_without_the_axiom(
    struct argv_slice2 *slice) __attribute__((nonnull(1)));
char *struct_field_array_element_is_flagged_without_the_axiom(
    struct argv_slice2 *slice)
{
	return slice->v[0]; /* ownership-expect: pointer-null */
}

/* The adversarial twin of pointer-safe.c's elements_withtok_array_and_
 * element_need_no_axiom: the SAME elements_withtok(null_terminated, argc)
 * contract, but indexed by `i` with no `i < argc` guard anywhere on this
 * path. elementProvenNullTerminated's own in-bounds proof
 * (aggregateIndexProven) must not grant nonnull for an index it cannot
 * show is actually inside the described extent -- confirming the new
 * per-element assertion is a real proof, not a blanket grant for any
 * read off an elements_withtok-annotated parameter. */
tokdef null_terminated l_unlimited implicit_drop string_literal;

int elements_withtok_unproven_index_is_still_flagged(
    int argc, char **argv elements_withtok(null_terminated, argc), int i)
{
	return argv[i][0] == '-'; /* ownership-expect: pointer-null */
}

/* The adversarial twin of pointer-safe.c's snprintf_with_proven_nonzero_
 * size_needs_no_restatement: the identical snprintf() call, but with a
 * caller-supplied size this path never proves nonzero.
 * snprintfSizeProvenNonzero must not grant the destination buffer nonnull
 * here -- confirming the grant really does require size to be provably
 * nonzero, not merely not-yet-shown-zero. */
int snprintf(char *s, size_t n, const char *fmt, ...) __attribute__((nonnull(3)));

int snprintf_with_unproven_size_is_still_flagged(char *buf, size_t n)
{
	snprintf(buf, n, "%s", "hi");
	return buf[0] == 'h'; /* ownership-expect: pointer-null */
}

/* The adversarial twins of pointer-safe.c's fd_get_after_successful_
 * install_needs_no_restatement: the same __fd_install()/__fd_get() names
 * and arities, but each missing one piece the real proof requires --
 * confirming fdGetArgProvenLive is a real proof, not a blanket grant for
 * any __fd_get() call reachable after any __fd_install() call. */
struct __fd { int state; };
int __fd_install(void *handle, unsigned flags, int type);
struct __fd *__fd_get(int fd);
void __plat_close(void *handle);
void unrelated_call(void);

/* No `if (fd < 0)` guard at all: fd is never proven nonnegative, so
 * __fd_get()'s "NULL with errno=EBADF" failure return is a real,
 * unexcluded possibility on this path. */
int fd_get_without_checking_install_result_is_still_flagged(void *handle)
{
	int fd = __fd_install(handle, 0, 0);
	struct __fd *f = __fd_get(fd);
	f->state = 1; /* ownership-expect: pointer-null */
	return fd;
}

/* The `if (fd < 0)` guard IS present, but an unrelated call happens
 * between __fd_install() and __fd_get() -- exactly the shape a real
 * close()/another __fd_install() reusing the slot would take.
 * PendingInstalledFd must be cleared by that intervening call, the same
 * way checkPostCall's own fallthrough treats every call it does not
 * itself recognize, so this __fd_get() is still flagged rather than
 * silently trusted through the unrelated call. */
int fd_get_after_intervening_call_is_still_flagged(void *handle)
{
	int fd = __fd_install(handle, 0, 0);
	if (fd < 0) { __plat_close(handle); return -1; }
	unrelated_call();
	struct __fd *f = __fd_get(fd);
	f->state = 2; /* ownership-expect: pointer-null */
	return fd;
}

/* The caller side of __attribute__((nonnull)): a possibly-null argument is
 * reported, not just a provably null one. */
static int nonnull_first_byte(const char *s) __attribute__((nonnull(1)));
static int nonnull_first_byte(const char *s) { return s[0]; }
int passes_unchecked_pointer(const char *maybe)
{
	return nonnull_first_byte(maybe); /* ownership-expect: pointer-null (nothing proves maybe nonnull) */
}

/* A nonnull parameter the body reassigns is no longer covered by its
 * declaration. */
const char *maybe_other(void);
static int forwards_reassigned(const char *s) __attribute__((nonnull(1)));
static int forwards_reassigned(const char *s)
{
	s = maybe_other();
	return nonnull_first_byte(s); /* ownership-expect: pointer-null (s was reassigned to a possibly-null value) */
}

/* Once main reassigns argv, the guarantee no longer covers it. */
char **maybe_argv(void);
static int takes_argv(int argc, char **argv) __attribute__((nonnull(2)));
static int takes_argv(int argc, char **argv) { return argc > 0 && argv[0] != 0; }
int main(int argc, char **argv)
{
	argv = maybe_argv();
	return takes_argv(argc, argv); /* ownership-expect: pointer-null (argv was reassigned to a possibly-null value) */
}

/* A _Nonnull field is read back as nonnull, so a store of a value nothing
 * proves nonnull is reported. */
struct nonnull_holder { char **_Nonnull words; };
void stores_unchecked(struct nonnull_holder *h, char **maybe) __attribute__((nonnull(1)));
void stores_unchecked(struct nonnull_holder *h, char **maybe)
{
	h->words = maybe; /* ownership-expect: pointer-null (maybe may be null) */
}

/* An initializer list binds every field at once: a missing or possibly
 * null value for a _Nonnull field is reported the same way. */
struct nonnull_pair { char **_Nonnull words; int n; };
int inits_unchecked(char **maybe)
{
	struct nonnull_pair p = { maybe, 1 }; /* ownership-expect: pointer-null (maybe may be null) */
	return p.n;
}
int inits_zeroed(void)
{
	struct nonnull_pair p = { 0 }; /* ownership-expect: pointer-null (words left zero) */
	return p.n;
}

struct union_record {
	int header;
	union {
		int tag;
		struct { int first, second; } payload;
	};
};

int union_member_outside_allocation(void)
{
	struct union_record *record = __malloc(sizeof(int));
	if (!record) return 0;
	return record->payload.second; /* ownership-expect: pointer-extent */
}

int union_member_at_unproved_index(struct union_record *record, int index)
{
	if (!record) return 0;
	return record[index].payload.second; /* ownership-expect: pointer-extent */
}

tokdef fixture_counted_bytes l_unlimited implicit_drop extent_at_least zero_vacuous;

int vacuous_span_read(const char *s withtok(fixture_counted_bytes(limit)),
                      size_t limit)
{
	if (limit) return 0;
	return s[0]; /* ownership-expect: pointer-null */
}

int overwritten_span_count(const char *s withtok(fixture_counted_bytes(limit)),
                           size_t limit)
{
	limit = 1;
	return limit ? s[0] : 0; /* ownership-expect: pointer-null */
}

int different_span_carrier(const char *s withtok(fixture_counted_bytes(limit)),
                           size_t limit, const char *other)
{
	(void)s;
	return limit ? other[0] : 0; /* ownership-expect: pointer-null */
}

int overwritten_span_carrier(const char *s withtok(fixture_counted_bytes(limit)),
                             size_t limit)
{
	s = 0;
	return limit ? s[0] : 0; /* ownership-expect: pointer-null */
}

int overwritten_asm_span_carrier(
    const char *s withtok(fixture_counted_bytes(limit)), size_t limit)
{
	__asm__ volatile ("" : "=r"(s) : "0"((const char *)0));
	return limit ? s[0] : 0; /* ownership-expect: pointer-null */
}

tokdef fixture_counted_elements l_unlimited implicit_drop element_extent zero_vacuous;

unsigned element_span_rejects_one_past(
    const unsigned *s withtok(fixture_counted_elements(n)), size_t n)
{
	if (n == 0) return 0;
	return s[n]; /* ownership-expect: pointer-extent */
}

unsigned element_span_rejects_wrapped_index(
    const unsigned *s withtok(fixture_counted_elements(n)), size_t n)
{
	if (n == 0) return 0;
	return s[n - 2]; /* ownership-expect: pointer-extent */
}

unsigned byte_span_does_not_supply_element_extent(
    const unsigned *s withtok(fixture_counted_bytes(n)), size_t n)
{
	if (n == 0) return 0;
	return s[n - 1]; /* ownership-expect: pointer-extent */
}

unsigned long long widened_access_exceeds_proven_element(
    const unsigned *s withtok(fixture_counted_elements(n)), size_t n)
{
	if (!s || n == 0) return 0;
	unsigned last = s[n - 1];
	const unsigned long long *wide = (const unsigned long long *)(const void *)s;
	return wide[n - 1] + last; /* ownership-expect: pointer-extent */
}

struct slot_message {
	int kind;
	union {
		unsigned value;
		void *pointer;
	} payload;
};

struct slot_queue {
	struct slot_message entries[2];
	struct slot_message other;
};

unsigned payload_past_array(const struct slot_queue *queue)
	__attribute__((nonnull(1)));
unsigned payload_past_array(const struct slot_queue *queue)
{
	const struct slot_message *past = queue->entries + 2;
	return past->payload.value; /* ownership-expect: pointer-extent */
}

unsigned payload_without_alignment(const void *object)
	__attribute__((nonnull(1)));
unsigned payload_without_alignment(const void *object)
{
	const struct slot_message *message = object;
	return message->payload.value; /* ownership-expect: pointer-alignment */
}

unsigned payload_from_short_allocation(void)
{
	struct slot_queue *queue = malloc(sizeof(struct slot_message));
	if (!queue) return 0;
	unsigned result = queue->entries[1].payload.value; /* ownership-expect: pointer-extent */
	free(queue);
	return result;
}

unsigned payload_from_widened_borrow(const struct slot_message *message)
	__attribute__((nonnull(1)));
unsigned payload_from_widened_borrow(const struct slot_message *message)
{
	const struct slot_queue *queue = (const void *)message;
	return queue->entries[1].payload.value; /* ownership-expect: pointer-extent */
}
