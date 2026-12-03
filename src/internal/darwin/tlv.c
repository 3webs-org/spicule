/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Thread-local variables (__thread / _Thread_local) for the Darwin
 * backend.
 *
 * clang compiles each one to a descriptor {thunk, key, offset} in the
 * image's __DATA,__thread_vars section and an access to `thunk(desc)`.
 * dyld fills in its own tlv_get_addr as the thunk, and that one calls
 * libsystem_pthread and libsystem_malloc the first time a thread touches
 * the image's variables. libpthread's pthread_self() verifies a signature
 * in the thread structure, munged with a per-process secret, and traps on
 * any thread it did not create -- measured: an access from a thread made
 * by thread_create_running() dies in pthread_self(). spicule creates its
 * threads itself (src/thread/darwin/plat_thread.c), so it has to own the
 * thread-local machinery the way crt/linux does for ELF TLS.
 *
 * Every image with thread-locals is a module, numbered from 0 in the
 * order it is registered and never renumbered: the program is module 0,
 * and each image src/dlfcn/darwin/plat_dlfcn.c loads gets the next
 * number. Every descriptor is rewritten to {spicule's thunk, module,
 * offset into the module's template}. Each thread has a vector of block
 * pointers, word 0 its capacity and word key + 1 module key's block,
 * allocated on the thread's first access by darwin_tlv_slow() and only
 * ever written by its own thread: the main thread's is
 * darwin_tlv_main_vec (the thunk recognizes the main thread by its TSD
 * base, so nothing libpthread or dyld put in that TSD is read), every
 * spicule thread's is DW_TSD_SLOT_TLV of its own TSD array (darwin/
 * tsd.h). The module table only grows; a larger copy replaces it and the
 * old one is kept, so a thread reading it while another registers a
 * module never sees freed memory.
 *
 * The program's own descriptors arrive from dyld rewritten with a private
 * encoding, so their offsets are not recoverable from them, and nothing
 * here reads that encoding. Instead, __darwin_tlv_init() calls each
 * descriptor's own thunk once, on the main thread -- exactly what compiled
 * code does -- to learn every variable's address. dyld initializes the
 * block from the image's template on that first access, so at this point
 * it is byte-for-byte the template: the lowest address is the start of
 * the block (the template begins with a variable), which is verified by
 * comparing the block with the template, and a mismatch is fatal at
 * startup rather than a wrong answer later. The main thread keeps that
 * block as its module 0 block. A loaded image's descriptors are as the
 * static linker wrote them, already {-, 0, offset}.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <stddef.h>
#include <string.h>
#include "unsafe_pointer.h"
#include "darwin/kern.h"
#include "darwin/abi.h"
#include "darwin/macho.h"
#include "darwin/tsd.h"
#include "darwin/tlv.h"

struct tlv_descriptor {
	void *(*thunk)(struct tlv_descriptor *);
	unsigned long key;
	unsigned long offset;
};

struct tlv_module {
	const unsigned char *tmpl;
	size_t init_size;
	size_t size;
	int live;
};

struct tlv_vector {
	unsigned long capacity;
	void *blocks[];
};

_Static_assert(sizeof(unsigned long) == 8 && sizeof(void *) == 8 &&
               offsetof(struct tlv_vector, blocks) == 8,
               "Darwin TLV thunks use an eight-byte capacity and block stride");

_Static_assert(DW_TSD_SLOT_TLV == 767, "darwin/<arch>/tlv_thunk.S hard-codes this slot");

static struct tlv_module *tlv_modules;
static unsigned long tlv_nmodules, tlv_capacity;

/* Read by the thunk (darwin/<arch>/tlv_thunk.S). */
void **darwin_tlv_main_tsd __asm__("___darwin_tlv_main_tsd");
void *darwin_tlv_main_vec __asm__("___darwin_tlv_main_vec");

static void tlv_fatal(const char *what) __attribute__((noreturn, nonnull(1)));
static _Noreturn void tlv_fatal(const char *what)
{
	static const char prefix[] = "spicule: thread-local setup failed: ";
	__k_write(2, prefix, sizeof prefix - 1);
	__k_write(2, what, strlen(what));
	__k_write(2, "\n", 1);
	__k_exit(111);
	__builtin_trap();
}

static void *tlv_map(size_t bytes)
{
	void *p = __k_mmap(0, bytes, DW_PROT_READ | DW_PROT_WRITE, DW_MAP_PRIVATE | DW_MAP_ANON, -1, 0);
	return p == DW_MAP_FAILED ? 0 : unsafe_assume_valid_pointer(p);
}

static void **own_vec_slot(void)
{
	void **tsd = __darwin_tsd_self();
	return tsd == darwin_tlv_main_tsd ? &darwin_tlv_main_vec : &tsd[DW_TSD_SLOT_TLV];
}

/* Append a module; -1 when memory runs out. Called with dlopen()'s
 * serialization (or before any second thread exists, for module 0). */
static long add_module(const unsigned char *tmpl, size_t init_size, size_t size)
{
	unsigned long n = tlv_nmodules;
	if (n == tlv_capacity) {
		unsigned long cap = tlv_capacity ? tlv_capacity * 2 : 16;
		struct tlv_module *m = tlv_map(cap * sizeof *m);
		if (!m) return -1;
		if (n) memcpy(m, tlv_modules, n * sizeof *m);
		__atomic_store_n(&tlv_modules, m, __ATOMIC_RELEASE);
		tlv_capacity = cap;
	}
	tlv_modules[n].tmpl = tmpl;
	tlv_modules[n].init_size = init_size;
	tlv_modules[n].size = size;
	tlv_modules[n].live = 1;
	__atomic_store_n(&tlv_nmodules, n + 1, __ATOMIC_RELEASE);
	return (long)n;
}

struct tlv_image {
	struct tlv_descriptor *descs;
	size_t ndesc;
	uintptr_t lo, hi, init_hi;
};

static void scan_image(const struct dw_mach_header_64 *mh, uintptr_t slide, struct tlv_image *out)
	__attribute__((nonnull(1, 3)));
static void scan_image(const struct dw_mach_header_64 *mh, uintptr_t slide, struct tlv_image *out)
{
	const unsigned char *lc = (const unsigned char *)(mh + 1);
	uint32_t c;
	out->descs = 0;
	out->ndesc = 0;
	out->lo = UINTPTR_MAX;
	out->hi = 0;
	out->init_hi = 0;
	for (c = 0; c < mh->ncmds; c++) {
		const struct dw_load_command *cmd = (const struct dw_load_command *)lc;
		if (cmd->cmd == DW_LC_SEGMENT_64) {
			const struct dw_segment_command_64 *seg = (const struct dw_segment_command_64 *)cmd;
			const struct dw_section_64 *sec = (const struct dw_section_64 *)(seg + 1);
			uint32_t s;
			for (s = 0; s < seg->nsects; s++) {
				uint32_t type = sec[s].flags & DW_SECTION_TYPE;
				uintptr_t a = (uintptr_t)sec[s].addr;
				uintptr_t e = a + (uintptr_t)sec[s].size;
				if (type == DW_S_THREAD_LOCAL_VARIABLES) {
					out->descs = (struct tlv_descriptor *)(a + slide);
					out->ndesc = (size_t)(sec[s].size / sizeof *out->descs);
				} else if (type == DW_S_THREAD_LOCAL_REGULAR || type == DW_S_THREAD_LOCAL_ZEROFILL) {
					if (a < out->lo) out->lo = a;
					if (e > out->hi) out->hi = e;
					if (type == DW_S_THREAD_LOCAL_REGULAR && e > out->init_hi) out->init_hi = e;
				}
			}
		}
		lc += cmd->cmdsize;
	}
}

int __darwin_tlv_init(void)
{
	const struct dw_mach_header_64 *mh = __darwin_own_image();
	const unsigned char *lc = (const unsigned char *)(mh + 1);
	struct tlv_image img;
	uintptr_t slide = 0, block;
	const unsigned char *tmpl;
	size_t size, init_size, i;
	uint32_t c;
	struct tlv_vector *vec;

	darwin_tlv_main_tsd = __darwin_tsd_self();
	for (c = 0; c < mh->ncmds; c++) {
		const struct dw_load_command *cmd = (const struct dw_load_command *)lc;
		if (cmd->cmd == DW_LC_SEGMENT_64) {
			const struct dw_segment_command_64 *seg = (const struct dw_segment_command_64 *)cmd;
			if (!strcmp(seg->segname, "__TEXT")) slide = (uintptr_t)mh - (uintptr_t)seg->vmaddr;
		}
		lc += cmd->cmdsize;
	}
	scan_image(mh, slide, &img);
	if (!img.ndesc) return 0;
	if (img.hi <= img.lo) tlv_fatal("descriptors without a template");

	tmpl = unsafe_assume_valid_pointer((const unsigned char *)(img.lo + slide));
	size = img.hi - img.lo;
	init_size = img.init_hi > img.lo ? img.init_hi - img.lo : 0;

	block = UINTPTR_MAX;
	for (i = 0; i < img.ndesc; i++) {
		uintptr_t a = (uintptr_t)img.descs[i].thunk(&img.descs[i]);
		if (a < block) block = a;
	}
	for (i = 0; i < img.ndesc; i++) {
		uintptr_t a = (uintptr_t)img.descs[i].thunk(&img.descs[i]);
		if (a - block >= size) tlv_fatal("variable outside the template");
		img.descs[i].offset = a - block;
	}
	if (init_size &&
	    memcmp(unsafe_assume_valid_pointer((const void *)block), tmpl, init_size))
		tlv_fatal("main-thread block does not match the template");

	if (add_module(tmpl, init_size, size) != 0) tlv_fatal("out of memory for the module table");
	vec = tlv_map(sizeof *vec + sizeof vec->blocks[0]);
	if (!vec) tlv_fatal("out of memory for the main thread's blocks");
	vec->capacity = 1;
	vec->blocks[0] = unsafe_assume_valid_pointer((void *)block);
	darwin_tlv_main_vec = vec;
	for (i = 0; i < img.ndesc; i++) {
		img.descs[i].key = 0;
		img.descs[i].thunk = (void *(*)(struct tlv_descriptor *))__darwin_tlv_get_addr;
	}
	return 0;
}

int __darwin_tlv_register(const struct dw_mach_header_64 *mh, unsigned long slide,
                          long *key, const char **why)
{
	struct tlv_image img;
	size_t size, i;
	long k;
	*key = -1;
	scan_image(mh, (uintptr_t)slide, &img);
	if (!img.ndesc) return 0;
	if (img.hi <= img.lo) { *why = "thread-local descriptors without a template"; return -1; }
	size = img.hi - img.lo;
	for (i = 0; i < img.ndesc; i++)
		if (img.descs[i].offset >= size) { *why = "thread-local variable outside its template"; return -1; }
	k = add_module(unsafe_assume_valid_pointer((const unsigned char *)(img.lo + slide)),
	               img.init_hi > img.lo ? img.init_hi - img.lo : 0, size);
	if (k < 0) { *why = "out of memory for the thread-local module table"; return -1; }
	for (i = 0; i < img.ndesc; i++) {
		img.descs[i].key = (unsigned long)k;
		img.descs[i].thunk = (void *(*)(struct tlv_descriptor *))__darwin_tlv_get_addr;
	}
	*key = k;
	return 0;
}

void __darwin_tlv_unregister(long key)
{
	struct tlv_vector *vec;
	if (key < 0 || (unsigned long)key >= tlv_nmodules) return;
	tlv_modules[key].live = 0;
	vec = *own_vec_slot();
	if (vec && (unsigned long)key < vec->capacity && vec->blocks[key]) {
		__k_munmap(vec->blocks[key], tlv_modules[key].size);
		vec->blocks[key] = 0;
	}
}

/* Called by the thunk's slow path (darwin/<arch>/tlv_thunk.S) with every
 * argument and vector register preserved: allocate this thread's block
 * for d's module, growing its vector to hold it, with signals blocked so
 * a handler's own thread-local access cannot see the vector half-built. */
void *darwin_tlv_slow(struct tlv_descriptor *d)
	__asm__("___darwin_tlv_slow") __attribute__((nonnull(1)));
void *darwin_tlv_slow(struct tlv_descriptor *d)
{
	unsigned long key = d->key;
	unsigned long n = __atomic_load_n(&tlv_nmodules, __ATOMIC_ACQUIRE);
	struct tlv_module *mods = __atomic_load_n(&tlv_modules, __ATOMIC_ACQUIRE);
	unsigned all = ~0u, old = 0;
	void **vp;
	struct tlv_vector *vec;
	unsigned long cap;
	unsigned char *b;

	if (key >= n || !mods[key].live) tlv_fatal("access to an unloaded image's thread-local");
	__k_pthread_sigmask(DW_SIG_BLOCK, &all, &old);
	vp = own_vec_slot();
	vec = *vp;
	cap = vec ? vec->capacity : 0;
	if (key >= cap) {
		unsigned long ncap = cap ? cap * 2 : 4;
		struct tlv_vector *nv;
		if (ncap <= key) ncap = key + 1;
		nv = tlv_map(sizeof *nv + ncap * sizeof nv->blocks[0]);
		if (!nv) tlv_fatal("out of memory for a thread's block vector");
		if (vec) {
			memcpy(nv->blocks, vec->blocks, cap * sizeof nv->blocks[0]);
			__k_munmap(vec, sizeof *vec + cap * sizeof vec->blocks[0]);
		}
		nv->capacity = ncap;
		*vp = nv;
		vec = nv;
	}
	b = vec->blocks[key];
	if (!b) {
		b = tlv_map(mods[key].size);
		if (!b) tlv_fatal("out of memory for a thread's block");
		memcpy(b, mods[key].tmpl, mods[key].init_size);
		vec->blocks[key] = b;
	}
	__k_pthread_sigmask(DW_SIG_SETMASK, &old, 0);
	return b + d->offset;
}

void __darwin_tlv_thread_exit(void)
{
	void **tsd = __darwin_tsd_self();
	struct tlv_vector *vec;
	unsigned long cap, k;
	if (tsd == darwin_tlv_main_tsd) return;
	vec = tsd[DW_TSD_SLOT_TLV];
	if (!vec) return;
	tsd[DW_TSD_SLOT_TLV] = 0;
	cap = vec->capacity;
	for (k = 0; k < cap; k++)
		if (vec->blocks[k]) __k_munmap(vec->blocks[k], tlv_modules[k].size);
	__k_munmap(vec, sizeof *vec + cap * sizeof vec->blocks[0]);
}

// NOLINTEND(misc-include-cleaner)
