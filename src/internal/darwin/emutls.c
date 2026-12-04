/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * GNU Darwin compilers emit emulated TLS descriptors even for libc's
 * own errno and signal state. This resolver cannot use pthread, errno
 * or the libc allocator. Mach-O native TLV uses a separate ABI.
 */
#include <string.h>
#include "libc.h"
#include "unsafe_pointer.h"
#include "darwin/kern.h"
#include "darwin/abi.h"
#include "darwin/tsd.h"
#include "darwin/tlv.h"

/* GCC mode(word), mode(word), mode(pointer), pointer on Darwin LP64.
 * The compiler initializes index to zero and the runtime owns it. */
struct emutls_descriptor {
	size_t size;
	size_t alignment;
	uintptr_t index;
	const void *initial;
};

_Static_assert(sizeof(struct emutls_descriptor) == 32 &&
               offsetof(struct emutls_descriptor, alignment) == 8 &&
               offsetof(struct emutls_descriptor, index) == 16 &&
               offsetof(struct emutls_descriptor, initial) == 24,
               "Darwin emutls descriptor ABI");
_Static_assert(__atomic_always_lock_free(sizeof(uintptr_t), 0), "emutls requires lock-free indices");

struct emutls_entry {
	struct emutls_entry *next;
	uintptr_t index;
	size_t bytes;
	void *value;
};

static void *main_entries;
static uintptr_t last_index;

static void **own_entries(void)
{
	void **tsd = __darwin_tsd_self();
	if (!tsd || !__darwin_tlv_main_tsd) __builtin_trap();
	if (tsd == __darwin_tlv_main_tsd) return &main_entries;
	return &tsd[DW_TSD_SLOT_EMUTLS];
}

static uintptr_t descriptor_index(struct emutls_descriptor *desc) __attribute__((nonnull(1)));
static uintptr_t descriptor_index(struct emutls_descriptor *desc)
{
	uintptr_t index = __atomic_load_n(&desc->index, __ATOMIC_ACQUIRE);
	uintptr_t last;
	if (index) return index;
	last = __atomic_load_n(&last_index, __ATOMIC_RELAXED);
	do {
		if (last == UINTPTR_MAX) __builtin_trap();
	} while (!__atomic_compare_exchange_n(&last_index, &last, last + 1, 1,
	                                      __ATOMIC_RELAXED, __ATOMIC_RELAXED));
	/* A losing first caller can leave a hole. No index is reused. */
	index = 0;
	if (__atomic_compare_exchange_n(&desc->index, &index, last + 1, 0,
	                                __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
		return last + 1;
	return index;
}

static void *find_entry(struct emutls_entry *entry, uintptr_t index)
{
	for (; entry; entry = entry->next)
		if (entry->index == index) return entry->value;
	return 0;
}

tokdef emutls_mask l_unlimited;


struct emutls_update {
	void **head;
	unsigned old_mask;
};

/* The imported kernel entry has no body for TokAlg to inspect. Bind its
 * successful native mask transitions to this transaction's carrier. */
#ifdef __clang_analyzer__
void unsafe_assume_emutls_signals_blocked(struct emutls_update *update grant(emutls_mask));
void unsafe_assume_emutls_signals_restored(struct emutls_update *update consume(emutls_mask));
#else
#define unsafe_assume_emutls_signals_blocked(update) ((void)(update))
#define unsafe_assume_emutls_signals_restored(update) ((void)(update))
#endif

static int block_signals(struct emutls_update *update grant(emutls_mask))
    __attribute__((nonnull(1)));
static int block_signals(struct emutls_update *update grant(emutls_mask))
{
	unsigned all = ~0u;
	int status = __k_pthread_sigmask(DW_SIG_BLOCK, &all, &update->old_mask);
	if (status == 0) unsafe_assume_emutls_signals_blocked(update);
	return status;
}

static void restore_signals(struct emutls_update *update consume(emutls_mask))
    __attribute__((nonnull(1)));
static void restore_signals(struct emutls_update *update consume(emutls_mask))
{
	if (__k_pthread_sigmask(DW_SIG_SETMASK, &update->old_mask, 0) != 0)
		__builtin_trap();
	unsafe_assume_emutls_signals_restored(update);
}

static void *initialize_entry(const struct emutls_update *update withtok(emutls_mask),
                              const struct emutls_descriptor *desc, uintptr_t index)
    __attribute__((nonnull(1, 2)));
static void *initialize_entry(const struct emutls_update *update withtok(emutls_mask),
                              const struct emutls_descriptor *desc, uintptr_t index)
{
	struct emutls_entry *previous = __atomic_load_n(update->head, __ATOMIC_ACQUIRE);
	void *value = find_entry(previous, index);
	struct emutls_entry *entry;
	size_t bytes, size, alignment;
	unsigned char *start;

	if (value) return value;
	alignment = desc->alignment;
	size = desc->size ? desc->size : 1;
	if (!alignment || (alignment & (alignment - 1)) ||
	    !__size_add_checked(sizeof *entry, alignment - 1, &bytes) ||
	    !__size_add_checked(bytes, size, &bytes))
		__builtin_trap();
	value = __k_mmap(0, bytes, DW_PROT_READ | DW_PROT_WRITE,
	                 DW_MAP_PRIVATE | DW_MAP_ANON, -1, 0);
	if (!value || value == DW_MAP_FAILED) __builtin_trap();
	entry = value;
	start = (unsigned char *)(entry + 1);
	value = unsafe_assume_valid_pointer(start + ((-(uintptr_t)start) & (alignment - 1)));
	if (desc->initial && desc->size)
		memcpy(value, desc->initial, desc->size);
	entry->index = index;
	entry->bytes = bytes;
	entry->value = value;
	entry->next = previous;
	/* Readers can be interrupted by a handler that prepends an entry.
	 * Published entries stay immutable until thread termination. */
	__atomic_store_n(update->head, entry, __ATOMIC_RELEASE);
	return value;
}

/* The compiler generates a call to this exact reserved ABI symbol. */
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
void *__emutls_get_address(void *descriptor) __attribute__((nonnull(1)));
void *__emutls_get_address(void *descriptor)
{
	struct emutls_descriptor *desc = descriptor;
	uintptr_t index = descriptor_index(desc);
	struct emutls_update update = { .head = own_entries() };
	struct emutls_entry *previous = __atomic_load_n(update.head, __ATOMIC_ACQUIRE);
	void *value = find_entry(previous, index);

	if (value) return value;
	if (block_signals(&update) != 0) __builtin_trap();
	value = initialize_entry(&update, desc, index);
	restore_signals(&update);
	return value;
}

/* This second reserved ABI symbol registers compiler-emitted common TLS. */
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
void __emutls_register_common(void *descriptor, size_t size, size_t alignment, void *initial)
    __attribute__((nonnull(1)));
void __emutls_register_common(void *descriptor, size_t size, size_t alignment, void *initial)
{
	struct emutls_descriptor *desc = descriptor;
	/* GCC emits this for common definitions at initialization. Existing
	 * per-thread addresses cannot change size or alignment afterwards. */
	if (__atomic_load_n(&desc->index, __ATOMIC_ACQUIRE)) __builtin_trap();
	if (size > desc->size) {
		desc->size = size;
		desc->initial = 0;
	}
	if (alignment > desc->alignment) desc->alignment = alignment;
	if (initial && size == desc->size) desc->initial = initial;
}

void __darwin_emutls_thread_exit(void)
{
	void **head = own_entries();
	struct emutls_entry *entry = __atomic_exchange_n(head, 0, __ATOMIC_RELAXED);
	/* The caller has masked signals and finished all user destructors. */
	while (entry) {
		struct emutls_entry *next = entry->next;
		__k_munmap(entry, entry->bytes);
		entry = next;
	}
}
