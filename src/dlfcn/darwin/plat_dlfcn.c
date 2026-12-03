/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * src/internal/plat_dlfcn.h's Darwin backend: spicule's own Mach-O
 * loader, the counterpart of src/dlfcn/linux/plat_dlfcn.c's ELF loader.
 * dyld's dlopen() lives in libdyld, outside the libsystem_kernel boundary
 * (darwin/kern.h), and the images it loads would run libSystem's
 * initializers against threads spicule created; this file maps, fixes up
 * and initializes an image itself, using only libsystem_kernel calls.
 *
 * What it loads: a 64-bit MH_DYLIB or MH_BUNDLE for this CPU (a slice of
 * a universal file included; arm64e is refused, its signed pointers need
 * keys only dyld holds), built against spicule the way programs are
 * (linked with lib/libSystem.tbd; -undefined dynamic_lookup for imports
 * the program provides).
 *
 *   - Segments are mapped from the file at their link-time distances
 *     inside one reservation; zero-fill tails are zeroed. A code
 *     signature, when present, is registered with the kernel first
 *     (F_ADDFILESIGS_RETURN, as dyld does), so code pages are checked
 *     against it. Measured: an ad-hoc signed process may run unregistered
 *     or unsigned pages too, so this is validation, not a requirement.
 *   - Fixups in both formats ld64 emits: the LC_DYLD_INFO rebase, bind
 *     and lazy-bind opcode streams (lazy binds are bound now, so
 *     RTLD_LAZY behaves as RTLD_NOW and no stub helper ever runs), and
 *     LC_DYLD_CHAINED_FIXUPS with DYLD_CHAINED_PTR_64 or _64_OFFSET
 *     pointers and any of the three import formats.
 *   - Imports bound to libSystem (every image links it) and flat-
 *     namespace lookups resolve against the running program: spicule is
 *     the C library here. A program's export trie lists every global it
 *     contains, read straight from memory, so this works for a stripped
 *     program too -- but only names the program actually linked in exist
 *     (the same limit the Linux loader has). Other LC_LOAD_DYLIB
 *     dependencies are loaded by this file (absolute, relative,
 *     @loader_path, @executable_path and @rpath paths, LC_RPATH of the
 *     image and the images that loaded it); a weak one may be missing.
 *     Any other system dylib only exists inside the shared cache, and
 *     re-exports are refused, both with a clear dlerror().
 *   - __DATA_CONST and other SG_READ_ONLY segments become read-only after
 *     fixups, like dyld's.
 *   - Thread-local variables: darwin/tlv.c takes over the image's
 *     descriptors as a new module with per-thread blocks.
 *   - Initializers (__mod_init_func pointers and __init_offsets) run after
 *     the image is complete, dependencies first. At dlclose() the image's
 *     __cxa_atexit() registrations run (its __dso_handle is its header;
 *     clang registers every Darwin __attribute__((destructor)) that way),
 *     then any __mod_term_func terminators.
 *
 * Like the Linux loader, every dlopen() maps a fresh, independent copy
 * and dependencies are never shared (see that file's "NAMESPACE
 * ISOLATION"), so dlclose() unloads exactly what its handle names.
 * dlopen()/dlclose() are serialized by one lock, recursive so that an
 * initializer may itself call dlopen().
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "libc.h"
#include "plat_dlfcn.h"
#include "unsafe_pointer.h"
#include "ownership_stubs.h"
#include "darwin/kern.h"
#include "darwin/abi.h"
#include "darwin/macho.h"
#include "darwin/tlv.h"

#define MAX_DEPTH 32
#define MAX_SEGS 16
#define DL_PATH_MAX 1024

#define DW_F_ADDFILESIGS_RETURN 97

#if defined(__aarch64__)
#define OWN_CPU DW_CPU_TYPE_ARM64
#else
#define OWN_CPU DW_CPU_TYPE_X86_64
#endif

#define REBASE_OPCODE_DONE 0x00
#define REBASE_OPCODE_SET_TYPE_IMM 0x10
#define REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB 0x20
#define REBASE_OPCODE_ADD_ADDR_ULEB 0x30
#define REBASE_OPCODE_ADD_ADDR_IMM_SCALED 0x40
#define REBASE_OPCODE_DO_REBASE_IMM_TIMES 0x50
#define REBASE_OPCODE_DO_REBASE_ULEB_TIMES 0x60
#define REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB 0x70
#define REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB 0x80

#define BIND_OPCODE_DONE 0x00
#define BIND_OPCODE_SET_DYLIB_ORDINAL_IMM 0x10
#define BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB 0x20
#define BIND_OPCODE_SET_DYLIB_SPECIAL_IMM 0x30
#define BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM 0x40
#define BIND_OPCODE_SET_TYPE_IMM 0x50
#define BIND_OPCODE_SET_ADDEND_SLEB 0x60
#define BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB 0x70
#define BIND_OPCODE_ADD_ADDR_ULEB 0x80
#define BIND_OPCODE_DO_BIND 0x90
#define BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB 0xa0
#define BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED 0xb0
#define BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB 0xc0
#define BIND_SYMBOL_FLAGS_WEAK_IMPORT 0x1
#define BIND_TYPE_POINTER 1
#define REBASE_TYPE_POINTER 1

#define ORDINAL_SELF 0
#define ORDINAL_MAIN (-1)
#define ORDINAL_FLAT (-2)
#define ORDINAL_WEAK (-3)

#define DYLD_CHAINED_PTR_64 2
#define DYLD_CHAINED_PTR_64_OFFSET 6
#define DYLD_CHAINED_PTR_START_NONE 0xffff
#define DYLD_CHAINED_IMPORT 1
#define DYLD_CHAINED_IMPORT_ADDEND 2
#define DYLD_CHAINED_IMPORT_ADDEND64 3

static const char libsystem_path[] = "/usr/lib/libSystem.B.dylib";

struct seg {
	uint64_t vmaddr, vmsize, fileoff, filesize;
	int initprot;
	uint32_t flags;
	int is_linkedit;
};

struct dlobj {
	unsigned char *reservation;
	size_t span;
	uintptr_t slide;
	const struct dw_mach_header_64 *mh;
	struct __darwin_trie trie;
	int has_trie;
	struct dlobj **deps;
	size_t ndeps;
	long tlv_key;
	void (**term)(void);
	size_t nterm;
	struct dlobj *next_live;
	char path[DL_PATH_MAX];
};

/* Load-time view of one image, freed once it is built. */
struct image {
	struct dlobj *obj;
	unsigned char *cmds;
	uint32_t ncmds, sizeofcmds;
	struct seg segs[MAX_SEGS];
	unsigned nsegs;
	const struct seg *linkedit;
	uint64_t text_vmaddr;
	const struct dw_dyld_info_command *dyld_info;
	const struct dw_linkedit_data_command *chained;
	const struct dw_linkedit_data_command *codesig;
	const char *rpaths[16];
	unsigned nrpaths;
	uintptr_t mh_addr;
	uint64_t mh_span;
};

/* The chain of images being loaded, innermost first: @rpath searches
 * each one's LC_RPATH entries, as dyld does. */
struct chain {
	const struct image *img;
	const struct chain *up;
};

/* The running program, as the target of libSystem and flat imports. */
static struct dlobj main_program;
#define MAIN_PROGRAM (&main_program)
static int main_ready;

static struct dlobj *live_objects;

/* ---- sticky error state; see plat_dlfcn.h's banner ------------------- */
static char err_buf[512];
static unsigned long err_seq;

static void seterr(const char *fmt withtok(null_terminated), ...) __attribute__((format(printf, 1, 2)));
static void seterr(const char *fmt withtok(null_terminated), ...)
{
	static const char fallback[] = "dynamic loader error";
	va_list ap;
	int rc;
	va_start(ap, fmt);
	rc = vsnprintf(err_buf, sizeof err_buf, fmt, ap);
	va_end(ap);
	if (rc < 0) memcpy(err_buf, fallback, sizeof fallback);
	err_seq++;
}

const char *__plat_dlerror(void) { return err_seq ? err_buf : NULL; }
unsigned long __plat_dlerror_seq(void) { return err_seq; }

/* ---- the loader lock: recursive, so an initializer may dlopen() ------- */
static pthread_mutex_t dl_mutex;
static pthread_once_t dl_mutex_once = PTHREAD_ONCE_INIT;
static int dl_mutex_error;

static void init_dl_mutex(void)
{
	pthread_mutexattr_t attr;
	int rc = pthread_mutexattr_init(&attr);

	if (rc) {
		dl_mutex_error = rc;
		return;
	}
	rc = pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
	if (!rc) rc = pthread_mutex_init(&dl_mutex, &attr);
	if (pthread_mutexattr_destroy(&attr)) abort();
	dl_mutex_error = rc;
}

static int prepare_dl_mutex(void)
{
	int rc = pthread_once(&dl_mutex_once, init_dl_mutex);

	return rc ? rc : dl_mutex_error;
}

/* ---- small parsing helpers -------------------------------------------- */
static const unsigned char *read_uleb(const unsigned char *p, const unsigned char *end, uint64_t *out)
	__attribute__((nonnull(3)));
static const unsigned char *read_uleb(const unsigned char *p, const unsigned char *end, uint64_t *out)
{
	uint64_t v = 0;
	unsigned shift = 0;
	for (;;) {
		unsigned char b;
		if (!p || p >= end || shift > 63) return 0;
		b = *p++;
		v |= (uint64_t)(b & 0x7f) << shift;
		shift += 7;
		if (!(b & 0x80)) break;
	}
	*out = v;
	return p;
}

static const unsigned char *read_sleb(const unsigned char *p, const unsigned char *end, int64_t *out)
	__attribute__((nonnull(3)));
static const unsigned char *read_sleb(const unsigned char *p, const unsigned char *end, int64_t *out)
{
	uint64_t v = 0;
	unsigned shift = 0;
	unsigned char b;
	do {
		if (!p || p >= end || shift > 63) return 0;
		b = *p++;
		v |= (uint64_t)(b & 0x7f) << shift;
		shift += 7;
	} while (b & 0x80);
	if (shift < 64 && (b & 0x40)) v |= ~(uint64_t)0 << shift;
	*out = (int64_t)v;
	return p;
}

/* A __LINKEDIT range named by file offset, as mapped, or NULL if it lies
 * outside the segment. */
static const unsigned char *linkedit(const struct image *img, uint32_t off, uint32_t size)
	__attribute__((nonnull(1)));
static const unsigned char *linkedit(const struct image *img, uint32_t off, uint32_t size)
{
	const struct seg *le = img->linkedit;
	if (!le || off < le->fileoff || (uint64_t)off + size > le->fileoff + le->filesize) return 0;
	return unsafe_assume_valid_pointer(
		(const unsigned char *)(img->obj->slide + le->vmaddr + (off - le->fileoff)));
}

/* The address `vmaddr + len` bytes inside segment `segidx` covers, or 0 if
 * it does not. */
static uintptr_t seg_addr(const struct image *img, uint64_t segidx, uint64_t off, uint64_t len)
	__attribute__((nonnull(1)));
static uintptr_t seg_addr(const struct image *img, uint64_t segidx, uint64_t off, uint64_t len)
{
	const struct seg *s;
	if (segidx >= img->nsegs) return 0;
	s = &img->segs[segidx];
	if (off > s->vmsize || len > s->vmsize - off) return 0;
	return (uintptr_t)(img->obj->slide + s->vmaddr + off);
}

static void dirname_of(const char *path withtok(null_terminated), char *out, size_t outsz)
	__attribute__((nonnull(1, 2)));
static void dirname_of(const char *path withtok(null_terminated), char *out, size_t outsz)
{
	const char *slash = strrchr(path, '/');
	size_t n = slash ? (size_t)(slash - path) : 1;
	if (!slash) path = ".";
	else if (n == 0) n = 1;
	if (n >= outsz) n = outsz - 1;
	memcpy(out, path, n);
	out[n] = 0;
}

/* `prefix` + `rest` into out; 0, or -1 if it does not fit. */
static int join(char *out, size_t outsz, const char *prefix withtok(null_terminated),
                const char *rest withtok(null_terminated)) __attribute__((nonnull(1, 3, 4)));
static int join(char *out, size_t outsz, const char *prefix withtok(null_terminated),
                const char *rest withtok(null_terminated))
{
	int n = snprintf(out, outsz, "%s%s", prefix, rest);
	return n < 0 || (size_t)n >= outsz ? -1 : 0;
}

static const char *executable_path(void)
{
	char **a;
	for (a = __darwin_apple; a && *a; a++)
		if (!strncmp(*a, "executable_path=", 16)) return *a + 16;
	return __argv && __argv[0] ? __argv[0] : "";
}

/* Expand a leading @loader_path/ or @executable_path/ in `in` for an image
 * at `loader`. 0, or -1 if the result does not fit. */
static int expand_path(char *out, size_t outsz, const char *in withtok(null_terminated),
                       const char *loader withtok(null_terminated)) __attribute__((nonnull(1, 3, 4)));
static int expand_path(char *out, size_t outsz, const char *in withtok(null_terminated),
                       const char *loader withtok(null_terminated))
{
	char dir[DL_PATH_MAX];
	if (!strncmp(in, "@loader_path", 12)) {
		dirname_of(loader, dir, sizeof dir);
		return join(out, outsz, dir, in + 12);
	}
	if (!strncmp(in, "@executable_path", 16)) {
		dirname_of(executable_path(), dir, sizeof dir);
		return join(out, outsz, dir, in + 16);
	}
	return join(out, outsz, "", in);
}

/* ---- the running program as an import target -------------------------- */
static int main_init(void)
{
	if (main_ready) return 0;
	if (__darwin_trie_open(__darwin_own_image(), &main_program.trie) != 0) {
		seterr("dlopen: the program has no export trie to resolve imports against");
		return -1;
	}
	main_program.has_trie = 1;
	main_program.mh = __darwin_own_image();
	main_ready = 1;
	return 0;
}

static _Noreturn void stub_binder_called(void)
{
	static const char msg[] = "spicule: a lazy-binding stub ran in an image spicule loaded\n";
	__k_write(2, msg, sizeof msg - 1);
	abort();
}

static void *lookup_in(const struct dlobj *o, const char *name withtok(null_terminated))
	__attribute__((nonnull(1, 2)));
static void *lookup_in(const struct dlobj *o, const char *name withtok(null_terminated))
{
	return o->has_trie ? __darwin_trie_lookup(&o->trie, name) : 0;
}

/* Search `o`, then its dependencies depth-first. */
static void *lookup_tree(const struct dlobj *o, const char *name withtok(null_terminated), int depth)
	__attribute__((nonnull(1, 2)));
static void *lookup_tree(const struct dlobj *o, const char *name withtok(null_terminated), int depth)
{
	void *p = lookup_in(o, name);
	size_t i;
	if (p || depth > MAX_DEPTH) return p;
	for (i = 0; i < o->ndeps; i++)
		if (o->deps[i] && o->deps[i] != MAIN_PROGRAM && (p = lookup_tree(o->deps[i], name, depth + 1)))
			return p;
	return 0;
}

/* Resolve one import of `img`. 0 with *out set (NULL for a missing weak
 * import), or -1 with dlerror() set. */
static int resolve_import(const struct image *img, int64_t ordinal, const char *name withtok(null_terminated),
                          int weak, void **out) __attribute__((nonnull(1, 3, 5)));
static int resolve_import(const struct image *img, int64_t ordinal, const char *name withtok(null_terminated),
                          int weak, void **out)
{
	const struct dlobj *o = img->obj;
	void *p = 0;
	if (!strcmp(name, "__tlv_bootstrap")) { *out = (void *)__darwin_tlv_get_addr; return 0; }
	if (!strcmp(name, "dyld_stub_binder")) { *out = (void *)stub_binder_called; return 0; }
	if (ordinal == ORDINAL_SELF) {
		p = lookup_in(o, name);
	} else if (ordinal == ORDINAL_MAIN) {
		p = lookup_in(MAIN_PROGRAM, name);
	} else if (ordinal == ORDINAL_FLAT || ordinal == ORDINAL_WEAK) {
		p = lookup_in(MAIN_PROGRAM, name);
		if (!p) p = lookup_tree(o, name, 0);
	} else if (ordinal > 0 && (uint64_t)ordinal <= o->ndeps) {
		const struct dlobj *d = o->deps[ordinal - 1];
		if (d) p = lookup_in(d, name);
	} else {
		seterr("dlopen: %s: import %s names library ordinal %lld, which does not exist",
		       o->path, name, (long long)ordinal);
		return -1;
	}
	if (!p && !weak) {
		seterr("dlopen: %s: symbol not found: %s", o->path, name);
		return -1;
	}
	*out = p;
	return 0;
}

/* ---- LC_DYLD_INFO opcode streams --------------------------------------- */
static int do_rebases(const struct image *img) __attribute__((nonnull(1)));
static int do_rebases(const struct image *img)
{
	const struct dw_dyld_info_command *di = img->dyld_info;
	const unsigned char *p, *end;
	uint64_t segidx = 0, off = 0;
	int bound = 1;
	if (!di->rebase_size) return 0;
	p = linkedit(img, di->rebase_off, di->rebase_size);
	if (!p) goto bad;
	end = p + di->rebase_size;
	while (p && p < end) {
		unsigned char op = *p & 0xf0, imm = *p & 0x0f;
		uint64_t count = 0, skip = 0, i;
		p++;
		switch (op) {
		case REBASE_OPCODE_DONE:
			return 0;
		case REBASE_OPCODE_SET_TYPE_IMM:
			if (imm != REBASE_TYPE_POINTER) goto bad;
			continue;
		case REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB:
			segidx = imm;
			p = read_uleb(p, end, &off);
			continue;
		case REBASE_OPCODE_ADD_ADDR_ULEB:
			p = read_uleb(p, end, &skip);
			off += skip;
			continue;
		case REBASE_OPCODE_ADD_ADDR_IMM_SCALED:
			off += (uint64_t)imm * 8;
			continue;
		case REBASE_OPCODE_DO_REBASE_IMM_TIMES:
			count = imm;
			break;
		case REBASE_OPCODE_DO_REBASE_ULEB_TIMES:
		case REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB:
			if (op == REBASE_OPCODE_DO_REBASE_ULEB_TIMES) p = read_uleb(p, end, &count);
			else { count = 1; p = read_uleb(p, end, &skip); }
			break;
		case REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB:
			p = read_uleb(p, end, &count);
			p = read_uleb(p, end, &skip);
			break;
		default:
			goto bad;
		}
		if (!p) goto bad;
		for (i = 0; i < count; i++) {
			uintptr_t a = seg_addr(img, segidx, off, 8);
			if (!a) { bound = 0; break; }
			*(uint64_t *)a += img->obj->slide;
			off += 8 + (op == REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB ||
			            op == REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB ? skip : 0);
		}
		if (!bound) goto bad;
	}
	if (p) return 0;
bad:
	seterr("dlopen: %s: malformed rebase information", img->obj->path);
	return -1;
}

/* One bind stream; `lazy` streams separate their entries with DONE. */
static int do_binds(const struct image *img, uint32_t foff, uint32_t fsize, int lazy)
	__attribute__((nonnull(1)));
static int do_binds(const struct image *img, uint32_t foff, uint32_t fsize, int lazy)
{
	const unsigned char *p, *end;
	uint64_t segidx = 0, off = 0;
	int64_t ordinal = 0, addend = 0;
	const char *name = 0;
	int weak = 0;
	if (!fsize) return 0;
	p = linkedit(img, foff, fsize);
	if (!p) goto bad;
	end = p + fsize;
	while (p && p < end) {
		unsigned char op = *p & 0xf0, imm = *p & 0x0f;
		uint64_t count = 1, skip = 0, u = 0, i;
		p++;
		switch (op) {
		case BIND_OPCODE_DONE:
			if (!lazy) return 0;
			continue;
		case BIND_OPCODE_SET_DYLIB_ORDINAL_IMM:
			ordinal = imm;
			continue;
		case BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB:
			p = read_uleb(p, end, &u);
			ordinal = (int64_t)u;
			continue;
		case BIND_OPCODE_SET_DYLIB_SPECIAL_IMM:
			ordinal = imm ? (int64_t)(int8_t)(0xf0 | imm) : 0;
			continue;
		case BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM: {
			size_t n = strnlen((const char *)p, (size_t)(end - p));
			if (n == (size_t)(end - p)) goto bad;
			name = (const char *)p;
			weak = (imm & BIND_SYMBOL_FLAGS_WEAK_IMPORT) != 0;
			p += n + 1;
			continue;
		}
		case BIND_OPCODE_SET_TYPE_IMM:
			if (imm != BIND_TYPE_POINTER) goto bad;
			continue;
		case BIND_OPCODE_SET_ADDEND_SLEB:
			p = read_sleb(p, end, &addend);
			continue;
		case BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB:
			segidx = imm;
			p = read_uleb(p, end, &off);
			continue;
		case BIND_OPCODE_ADD_ADDR_ULEB:
			p = read_uleb(p, end, &skip);
			off += skip;
			continue;
		case BIND_OPCODE_DO_BIND:
			break;
		case BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB:
			p = read_uleb(p, end, &skip);
			break;
		case BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED:
			skip = (uint64_t)imm * 8;
			break;
		case BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB:
			p = read_uleb(p, end, &count);
			p = read_uleb(p, end, &skip);
			break;
		default:
			goto bad;
		}
		if (!p || !name) goto bad;
		{
			void *target;
			unsafe_assume_string_terminated(name);
			if (resolve_import(img, ordinal, name, weak, &target) != 0) return -1;
			for (i = 0; i < count; i++) {
				uintptr_t a = seg_addr(img, segidx, off, 8);
				if (!a) goto bad;
				*(uint64_t *)a = target ? (uint64_t)(uintptr_t)target + (uint64_t)addend : 0;
				off += 8 + skip;
			}
		}
	}
	if (p) return 0;
bad:
	seterr("dlopen: %s: malformed bind information", img->obj->path);
	return -1;
}

/* ---- LC_DYLD_CHAINED_FIXUPS -------------------------------------------- */
static int do_chained(const struct image *img) __attribute__((nonnull(1)));
static int do_chained(const struct image *img)
{
	const struct dw_linkedit_data_command *c = img->chained;
	const unsigned char *blob = linkedit(img, c->dataoff, c->datasize);
	const struct dw_dyld_chained_fixups_header *h = (const struct dw_dyld_chained_fixups_header *)blob;
	const unsigned char *starts, *imports, *symbols;
	void **targets = 0;
	uint32_t seg_count, i, isz;
	int rc = -1;

	if (!blob || c->datasize < sizeof *h || h->fixups_version != 0 || h->symbols_format != 0) goto bad;
	isz = h->imports_format == DYLD_CHAINED_IMPORT ? 4 :
	      h->imports_format == DYLD_CHAINED_IMPORT_ADDEND ? 8 :
	      h->imports_format == DYLD_CHAINED_IMPORT_ADDEND64 ? 16 : 0;
	if (!isz || h->starts_offset >= c->datasize || h->imports_offset > c->datasize ||
	    h->symbols_offset > c->datasize ||
	    (uint64_t)h->imports_count * isz > c->datasize - h->imports_offset)
		goto bad;
	starts = blob + h->starts_offset;
	imports = blob + h->imports_offset;
	symbols = blob + h->symbols_offset;

	if (h->imports_count) {
		targets = calloc(h->imports_count, sizeof *targets);
		if (!targets) { seterr("dlopen: %s: out of memory", img->obj->path); return -1; }
	}
	for (i = 0; i < h->imports_count; i++) {
		const unsigned char *e = imports + (size_t)i * isz;
		int64_t ordinal, addend = 0;
		uint64_t name_off;
		int weak;
		const char *name;
		if (isz == 16) {
			uint64_t w;
			memcpy(&w, e, 8);
			ordinal = (int64_t)(w & 0xffff);
			if (ordinal > 0xfff0) ordinal = (int64_t)(int16_t)ordinal;
			weak = (int)((w >> 16) & 1);
			name_off = w >> 32;
			memcpy(&addend, e + 8, 8);
		} else {
			uint32_t w;
			memcpy(&w, e, 4);
			ordinal = (int64_t)(w & 0xff);
			if (ordinal > 0xf0) ordinal = (int64_t)(int8_t)ordinal;
			weak = (int)((w >> 8) & 1);
			name_off = w >> 9;
			if (isz == 8) {
				int32_t a32;
				memcpy(&a32, e + 4, 4);
				addend = a32;
			}
		}
		if (name_off >= c->datasize - h->symbols_offset) goto bad;
		name = (const char *)symbols + name_off;
		if (strnlen(name, c->datasize - h->symbols_offset - name_off) ==
		    c->datasize - h->symbols_offset - name_off) goto bad;
		unsafe_assume_string_terminated(name);
		if (resolve_import(img, ordinal, name, weak, &targets[i]) != 0) goto out;
		if (targets[i]) targets[i] = (char *)targets[i] + addend;
	}

	memcpy(&seg_count, starts, 4);
	if ((uint64_t)h->starts_offset + 4 + (uint64_t)seg_count * 4 > c->datasize) goto bad;
	for (i = 0; i < seg_count; i++) {
		const struct dw_dyld_chained_starts_in_segment *ss;
		uint32_t soff;
		unsigned pg;
		memcpy(&soff, starts + 4 + (size_t)i * 4, 4);
		if (!soff) continue;
		if ((uint64_t)h->starts_offset + soff + sizeof *ss > c->datasize) goto bad;
		ss = (const struct dw_dyld_chained_starts_in_segment *)(starts + soff);
		if ((uint64_t)h->starts_offset + soff + sizeof *ss + (uint64_t)ss->page_count * 2 > c->datasize)
			goto bad;
		if (ss->pointer_format != DYLD_CHAINED_PTR_64 && ss->pointer_format != DYLD_CHAINED_PTR_64_OFFSET) {
			seterr("dlopen: %s: chained pointer format %u is not supported", img->obj->path,
			       (unsigned)ss->pointer_format);
			goto out;
		}
		for (pg = 0; pg < ss->page_count; pg++) {
			uint64_t at;
			unsigned steps = 0;
			if (ss->page_start[pg] == DYLD_CHAINED_PTR_START_NONE) continue;
			at = ss->segment_offset + (uint64_t)pg * ss->page_size + ss->page_start[pg];
			for (;;) {
				uintptr_t a = (uintptr_t)img->mh_addr + at;
				uint64_t v, next, out;
				if (at + 8 > img->mh_span || ++steps > 1u << 16) goto bad;
				memcpy(&v, (void *)a, 8);
				next = (v >> 51) & 0xfff;
				if (v >> 63) {
					uint64_t ord = v & 0xffffff, add = (v >> 24) & 0xff;
					if (ord >= h->imports_count) goto bad;
					out = targets[ord] ? (uint64_t)(uintptr_t)targets[ord] + add : 0;
				} else {
					uint64_t target = v & 0xfffffffffull, high8 = (v >> 36) & 0xff;
					out = ss->pointer_format == DYLD_CHAINED_PTR_64 ? target + img->obj->slide
					                                                 : (uint64_t)img->mh_addr + target;
					out |= high8 << 56;
				}
				memcpy((void *)a, &out, 8);
				if (!next) break;
				at += next * 4;
			}
		}
	}
	rc = 0;
	goto out;
bad:
	seterr("dlopen: %s: malformed chained fixups", img->obj->path);
out:
	free(targets);
	return rc;
}

/* ---- mapping ----------------------------------------------------------- */

/* Find this CPU's slice. 0 with *slice_off set, or -1. */
static int pick_slice(int fd, const char *path withtok(null_terminated), uint64_t *slice_off)
	__attribute__((nonnull(2, 3)));
static int pick_slice(int fd, const char *path withtok(null_terminated), uint64_t *slice_off)
{
	struct dw_fat_header fh;
	uint32_t n, i;
	*slice_off = 0;
	if (__k_pread(fd, &fh, sizeof fh, 0) != (ssize_t)sizeof fh) {
		seterr("dlopen: %s: not a Mach-O file", path);
		return -1;
	}
	if (fh.magic != __builtin_bswap32(DW_FAT_MAGIC)) return 0;
	n = __builtin_bswap32(fh.nfat_arch);
	for (i = 0; i < n && i < 64; i++) {
		struct dw_fat_arch fa;
		long long offset = (long long)sizeof fh + (long long)i * (long long)sizeof fa;
		if (__k_pread(fd, &fa, sizeof fa, offset) != (ssize_t)sizeof fa) break;
		if ((int32_t)__builtin_bswap32((uint32_t)fa.cputype) == OWN_CPU &&
		    ((int32_t)__builtin_bswap32((uint32_t)fa.cpusubtype) & DW_CPU_SUBTYPE_MASK) != DW_CPU_SUBTYPE_ARM64E) {
			*slice_off = __builtin_bswap32(fa.offset);
			return 0;
		}
	}
	seterr("dlopen: %s: no slice for this CPU", path);
	return -1;
}

/* Read the header and load commands and collect what loading needs. */
static int parse_commands(int fd, uint64_t slice_off, struct image *img) __attribute__((nonnull(3)));
static int parse_commands(int fd, uint64_t slice_off, struct image *img)
{
	const char *path = img->obj->path;
	struct dw_mach_header_64 mh;
	uint32_t i, at = 0;
	int have_text = 0;
	if (__k_pread(fd, &mh, sizeof mh, (long long)slice_off) != (ssize_t)sizeof mh || mh.magic != DW_MH_MAGIC_64) {
		seterr("dlopen: %s: not a 64-bit Mach-O file", path);
		return -1;
	}
	if (mh.cputype != OWN_CPU || (mh.cpusubtype & DW_CPU_SUBTYPE_MASK) == DW_CPU_SUBTYPE_ARM64E) {
		seterr("dlopen: %s: built for another CPU", path);
		return -1;
	}
	if (mh.filetype != DW_MH_DYLIB && mh.filetype != DW_MH_BUNDLE) {
		seterr("dlopen: %s: not a dylib or bundle", path);
		return -1;
	}
	if (mh.sizeofcmds > (1u << 24)) goto bad;
	img->cmds = malloc(mh.sizeofcmds ? mh.sizeofcmds : 1);
	if (!img->cmds) { seterr("dlopen: %s: out of memory", path); return -1; }
	if (__k_pread(fd, img->cmds, mh.sizeofcmds, (long long)(slice_off + sizeof mh)) != (ssize_t)mh.sizeofcmds)
		goto bad;
	img->ncmds = mh.ncmds;
	img->sizeofcmds = mh.sizeofcmds;
	for (i = 0; i < mh.ncmds; i++) {
		const struct dw_load_command *c = (const struct dw_load_command *)(img->cmds + at);
		if (at + sizeof *c > mh.sizeofcmds || c->cmdsize < sizeof *c || c->cmdsize > mh.sizeofcmds - at) goto bad;
		switch (c->cmd) {
		case DW_LC_SEGMENT_64: {
			const struct dw_segment_command_64 *sc = (const struct dw_segment_command_64 *)c;
			struct seg *sg;
			if (c->cmdsize < sizeof *sc || img->nsegs == MAX_SEGS) goto bad;
			sg = &img->segs[img->nsegs++];
			sg->vmaddr = sc->vmaddr;
			sg->vmsize = sc->vmsize;
			sg->fileoff = sc->fileoff;
			sg->filesize = sc->filesize;
			sg->initprot = sc->initprot;
			sg->flags = sc->flags;
			sg->is_linkedit = !memcmp(sc->segname, "__LINKEDIT", sizeof "__LINKEDIT");
			if (sg->filesize > sg->vmsize) goto bad;
			if (!memcmp(sc->segname, "__TEXT", sizeof "__TEXT")) {
				img->text_vmaddr = sc->vmaddr;
				have_text = 1;
			}
			if (sg->is_linkedit) img->linkedit = sg;
			break;
		}
		case DW_LC_DYLD_INFO:
		case DW_LC_DYLD_INFO_ONLY:
			if (c->cmdsize < sizeof *img->dyld_info) goto bad;
			img->dyld_info = (const struct dw_dyld_info_command *)c;
			break;
		case DW_LC_DYLD_CHAINED_FIXUPS:
			if (c->cmdsize < sizeof *img->chained) goto bad;
			img->chained = (const struct dw_linkedit_data_command *)c;
			break;
		case DW_LC_CODE_SIGNATURE:
			if (c->cmdsize < sizeof *img->codesig) goto bad;
			img->codesig = (const struct dw_linkedit_data_command *)c;
			break;
		case DW_LC_RPATH: {
			const struct dw_rpath_command *r = (const struct dw_rpath_command *)c;
			if (c->cmdsize < sizeof *r || r->path_offset >= c->cmdsize ||
			    !memchr((const char *)c + r->path_offset, 0, c->cmdsize - r->path_offset)) goto bad;
			if (img->nrpaths < sizeof img->rpaths / sizeof img->rpaths[0])
				img->rpaths[img->nrpaths++] = (const char *)c + r->path_offset;
			break;
		}
		case DW_LC_LOAD_DYLIB:
		case DW_LC_LOAD_WEAK_DYLIB:
		case DW_LC_LAZY_LOAD_DYLIB:
		case DW_LC_LOAD_UPWARD_DYLIB:
		case DW_LC_REEXPORT_DYLIB: {
			const struct dw_dylib_command *d = (const struct dw_dylib_command *)c;
			if (c->cmdsize < sizeof *d || d->name_offset >= c->cmdsize ||
			    !memchr((const char *)c + d->name_offset, 0, c->cmdsize - d->name_offset)) goto bad;
			img->obj->ndeps++;
			break;
		}
		default:
			break;
		}
		at += c->cmdsize;
	}
	if (!have_text || !img->linkedit) goto bad;
	return 0;
bad:
	seterr("dlopen: %s: malformed load commands", path);
	return -1;
}

static int prot_of(int vmprot) { return vmprot & (DW_PROT_READ | DW_PROT_WRITE | DW_PROT_EXEC); }

/* Reserve the image's span and map every segment into it. */
static int map_segments(int fd, uint64_t slice_off, struct image *img) __attribute__((nonnull(3)));
static int map_segments(int fd, uint64_t slice_off, struct image *img)
{
	struct dlobj *o = img->obj;
	uint64_t lo = UINT64_MAX, hi = 0;
	unsigned i;
	void *r;
	for (i = 0; i < img->nsegs; i++) {
		const struct seg *s = &img->segs[i];
		if (!s->vmsize) continue;
		if (s->vmaddr < lo) lo = s->vmaddr;
		if (s->vmaddr + s->vmsize > hi) hi = s->vmaddr + s->vmsize;
	}
	if (hi <= lo || hi - lo > ((uint64_t)1 << 40)) {
		seterr("dlopen: %s: malformed segment layout", o->path);
		return -1;
	}
	r = __k_mmap(0, (size_t)(hi - lo), DW_PROT_NONE, DW_MAP_PRIVATE | DW_MAP_ANON, -1, 0);
	if (r == DW_MAP_FAILED) {
		seterr("dlopen: %s: cannot reserve %llu bytes", o->path, (unsigned long long)(hi - lo));
		return -1;
	}
	o->reservation = unsafe_assume_valid_pointer((unsigned char *)r);
	o->span = (size_t)(hi - lo);
	o->slide = (uintptr_t)o->reservation - (uintptr_t)lo;
	for (i = 0; i < img->nsegs; i++) {
		const struct seg *s = &img->segs[i];
		unsigned char *at = (unsigned char *)(o->slide + s->vmaddr);
		int prot = prot_of(s->initprot);
		if (!s->vmsize) continue;
		if (__k_mprotect(at, (size_t)s->vmsize, prot) != 0) goto fail;
		if (s->filesize) {
			uint64_t end = s->filesize, page = PAGESIZE;
			if (__k_mmap(at, (size_t)s->filesize, prot, DW_MAP_PRIVATE | DW_MAP_FIXED, fd,
			             (long long)(slice_off + s->fileoff)) == DW_MAP_FAILED)
				goto fail;
			if (s->vmsize > s->filesize && (end & (page - 1)) && (prot & DW_PROT_WRITE)) {
				uint64_t zend = (end + page - 1) & ~(page - 1);
				if (zend > s->vmsize) zend = s->vmsize;
				memset(at + end, 0, (size_t)(zend - end));
			}
		}
	}
	img->mh_addr = (uintptr_t)(o->slide + img->text_vmaddr);
	img->mh_span = hi - img->text_vmaddr;
	o->mh = unsafe_assume_valid_pointer((const struct dw_mach_header_64 *)img->mh_addr);
	return 0;
fail:
	seterr("dlopen: %s: cannot map its segments", o->path);
	return -1;
}

/* Make every non-executable segment writable for fixups (`open`), or put
 * every segment back to its own protection, read-only where the linker
 * asked for it. */
static int set_fixup_protection(const struct image *img, int open) __attribute__((nonnull(1)));
static int set_fixup_protection(const struct image *img, int open)
{
	unsigned i;
	for (i = 0; i < img->nsegs; i++) {
		const struct seg *s = &img->segs[i];
		int prot = prot_of(s->initprot);
		if (!s->vmsize || s->is_linkedit || (prot & DW_PROT_EXEC)) continue;
		if (open) prot = DW_PROT_READ | DW_PROT_WRITE;
		else if (s->flags & DW_SG_READ_ONLY) prot = DW_PROT_READ;
		if (__k_mprotect((void *)(img->obj->slide + s->vmaddr), (size_t)s->vmsize, prot) != 0) {
			seterr("dlopen: %s: cannot change segment protection", img->obj->path);
			return -1;
		}
	}
	return 0;
}

/* ---- initializers and terminators ------------------------------------- */
typedef void (*init_fn)(int, char **, char **, char **);

static int run_initializers(struct image *img) __attribute__((nonnull(1)));
static int run_initializers(struct image *img)
{
	struct dlobj *o = img->obj;
	uint32_t i, at = 0;
	for (i = 0; i < img->ncmds; i++) {
		const struct dw_load_command *c = (const struct dw_load_command *)(img->cmds + at);
		at += c->cmdsize;
		if (c->cmd == DW_LC_SEGMENT_64) {
			const struct dw_segment_command_64 *sc = (const struct dw_segment_command_64 *)c;
			const struct dw_section_64 *sec = (const struct dw_section_64 *)(sc + 1);
			uint32_t k;
			if ((uint64_t)sc->nsects * sizeof *sec > c->cmdsize - sizeof *sc) return -1;
			for (k = 0; k < sc->nsects; k++) {
				uint32_t type = sec[k].flags & DW_SECTION_TYPE;
				uintptr_t a = (uintptr_t)(o->slide + sec[k].addr);
				size_t n, j;
				if (sec[k].addr < img->text_vmaddr || sec[k].size > img->mh_span ||
				    sec[k].addr - img->text_vmaddr > img->mh_span - sec[k].size) continue;
				if (type == DW_S_MOD_INIT_FUNC_POINTERS) {
					n = (size_t)(sec[k].size / sizeof(void *));
					for (j = 0; j < n; j++)
						((init_fn *)a)[j](__argc, __argv, environ, __darwin_apple);
				} else if (type == DW_S_INIT_FUNC_OFFSETS) {
					n = (size_t)(sec[k].size / 4);
					for (j = 0; j < n; j++) {
						uint32_t off = ((const uint32_t *)a)[j];
						if (off >= img->mh_span) return -1;
						((init_fn)(img->mh_addr + off))(__argc, __argv, environ, __darwin_apple);
					}
				} else if (type == DW_S_MOD_TERM_FUNC_POINTERS) {
					void (**t)(void);
					n = (size_t)(sec[k].size / sizeof(void *));
					if (!n) continue;
					t = realloc(o->term, (o->nterm + n) * sizeof *t);
					if (!t) return -1;
					o->term = t;
					for (j = 0; j < n; j++) o->term[o->nterm++] = ((void (**)(void))a)[j];
				}
			}
		}
	}
	return 0;
}

/* ---- loading ----------------------------------------------------------- */
static struct dlobj *load_object(const char *file withtok(null_terminated), int depth, const struct chain *up)
	__attribute__((nonnull(1)));
static void unload_object(struct dlobj *o);

/* Open a dependency named by an LC_LOAD_DYLIB path. NULL with dlerror()
 * set, or MAIN_PROGRAM for libSystem. */
static struct dlobj *load_dependency(const char *name withtok(null_terminated), int depth, const struct chain *ch)
	__attribute__((nonnull(1, 3)));
static struct dlobj *load_dependency(const char *name withtok(null_terminated), int depth, const struct chain *ch)
{
	char path[DL_PATH_MAX];
	const struct chain *c;
	if (!strcmp(name, libsystem_path)) return MAIN_PROGRAM;
	if (!strncmp(name, "/usr/lib/", 9) || !strncmp(name, "/System/", 8)) {
		seterr("dlopen: %s: depends on %s, a system library spicule cannot load", ch->img->obj->path, name);
		return 0;
	}
	if (!strncmp(name, "@rpath/", 7)) {
		for (c = ch; c; c = c->up) {
			unsigned i;
			for (i = 0; i < c->img->nrpaths; i++) {
				char dir[DL_PATH_MAX];
				const char *rp = c->img->rpaths[i];
				unsafe_assume_string_terminated(rp);
				if (expand_path(dir, sizeof dir, rp, c->img->obj->path) != 0 ||
				    join(path, sizeof path, dir, name + 6) != 0) continue;
				if (__k_faccessat(DW_AT_FDCWD, path, 4, 0) == 0) return load_object(path, depth, ch);
			}
		}
		seterr("dlopen: %s: cannot find %s on its run paths", ch->img->obj->path, name);
		return 0;
	}
	if (expand_path(path, sizeof path, name, ch->img->obj->path) != 0) {
		seterr("dlopen: %s: dependency path too long", ch->img->obj->path);
		return 0;
	}
	return load_object(path, depth, ch);
}

static int load_dependencies(struct image *img, int depth, const struct chain *up) __attribute__((nonnull(1)));
static int load_dependencies(struct image *img, int depth, const struct chain *up)
{
	struct dlobj *o = img->obj;
	struct chain ch;
	uint32_t i, at = 0;
	size_t n = 0;
	ch.img = img;
	ch.up = up;
	if (!o->ndeps) return 0;
	o->deps = calloc(o->ndeps, sizeof *o->deps);
	if (!o->deps) { seterr("dlopen: %s: out of memory", o->path); return -1; }
	for (i = 0; i < img->ncmds; i++) {
		const struct dw_load_command *c = (const struct dw_load_command *)(img->cmds + at);
		at += c->cmdsize;
		if (c->cmd != DW_LC_LOAD_DYLIB && c->cmd != DW_LC_LOAD_WEAK_DYLIB && c->cmd != DW_LC_LAZY_LOAD_DYLIB &&
		    c->cmd != DW_LC_LOAD_UPWARD_DYLIB && c->cmd != DW_LC_REEXPORT_DYLIB)
			continue;
		{
			const char *name = (const char *)c + ((const struct dw_dylib_command *)c)->name_offset;
			unsafe_assume_string_terminated(name);
			if (c->cmd == DW_LC_REEXPORT_DYLIB) {
				seterr("dlopen: %s: re-exports %s, which spicule's loader does not support", o->path, name);
				return -1;
			}
			o->deps[n] = load_dependency(name, depth + 1, &ch);
			if (!o->deps[n] && c->cmd != DW_LC_LOAD_WEAK_DYLIB) return -1;
			n++;
		}
	}
	return 0;
}

static struct dlobj *load_object(const char *file withtok(null_terminated), int depth, const struct chain *up)
{
	struct image img;
	struct dlobj *o;
	uint64_t slice_off;
	int fd;
	const char *why = "";

	if (depth > MAX_DEPTH) {
		seterr("dlopen: %s: dependencies nest more than %d deep", file, MAX_DEPTH);
		return 0;
	}
	memset(&img, 0, sizeof img);
	o = calloc(1, sizeof *o);
	if (!o) { seterr("dlopen: out of memory"); return 0; }
	o->tlv_key = -1;
	if (strlen(file) >= sizeof o->path) {
		seterr("dlopen: path too long");
		free(o);
		return 0;
	}
	strcpy(o->path, file);
	img.obj = o;

	fd = __k_open(file, DW_O_RDONLY | DW_O_CLOEXEC);
	if (fd < 0) {
		seterr("dlopen: %s: %s", file, strerror(__darwin_errno()));
		free(o);
		return 0;
	}
	if (pick_slice(fd, o->path, &slice_off) != 0 || parse_commands(fd, slice_off, &img) != 0) goto fail_fd;
	if (img.codesig) {
		struct {
			long long fs_file_start;
			void *fs_blob_start;
			size_t fs_blob_size;
			size_t fs_fsignatures_size;
			char fs_cdhash[20];
			int fs_hash_type;
		} fs;
		memset(&fs, 0, sizeof fs);
		fs.fs_file_start = (long long)slice_off;
		fs.fs_blob_start = (void *)(uintptr_t)img.codesig->dataoff;
		fs.fs_blob_size = img.codesig->datasize;
		if (__k_fcntl(fd, DW_F_ADDFILESIGS_RETURN, &fs) != 0) {
			seterr("dlopen: %s: the kernel rejected its code signature: %s", file, strerror(__darwin_errno()));
			goto fail_fd;
		}
	}
	if (map_segments(fd, slice_off, &img) != 0) goto fail_fd;
	__k_close(fd);
	o->has_trie = __darwin_trie_open(o->mh, &o->trie) == 0;

	if (load_dependencies(&img, depth, up) != 0) goto fail;
	if (set_fixup_protection(&img, 1) != 0) goto fail;
	if (img.chained) {
		if (do_chained(&img) != 0) goto fail;
	} else if (img.dyld_info) {
		if (do_rebases(&img) != 0 ||
		    do_binds(&img, img.dyld_info->bind_off, img.dyld_info->bind_size, 0) != 0 ||
		    do_binds(&img, img.dyld_info->lazy_bind_off, img.dyld_info->lazy_bind_size, 1) != 0)
			goto fail;
	}
	if (__darwin_tlv_register(o->mh, (unsigned long)o->slide, &o->tlv_key, &why) != 0) {
		seterr("dlopen: %s: %s", file, why);
		goto fail;
	}
	if (set_fixup_protection(&img, 0) != 0) goto fail;
	o->next_live = live_objects;
	live_objects = o;
	if (run_initializers(&img) != 0) {
		seterr("dlopen: %s: malformed initializer section", file);
		free(img.cmds);
		unload_object(o);
		return 0;
	}
	free(img.cmds);
	return o;

fail_fd:
	__k_close(fd);
fail:
	free(img.cmds);
	unload_object(o);
	return 0;
}

static void unload_object(struct dlobj *o)
{
	struct dlobj **pp;
	size_t i;
	for (pp = &live_objects; *pp; pp = &(*pp)->next_live)
		if (*pp == o) {
			*pp = o->next_live;
			__cxa_finalize((void *)o->mh);
			while (o->nterm) o->term[--o->nterm]();
			break;
		}
	__darwin_tlv_unregister(o->tlv_key);
	if (o->reservation) __k_munmap(o->reservation, o->span);
	for (i = 0; i < o->ndeps; i++)
		if (o->deps && o->deps[i] && o->deps[i] != MAIN_PROGRAM) unload_object(o->deps[i]);
	free(o->deps);
	free(o->term);
	free(o);
}

/* ---- plat_dlfcn.h ------------------------------------------------------ */
void *__plat_dlopen(const char *file, int mode)
{
	struct dlobj *o;
	(void)mode;
	if (prepare_dl_mutex() || pthread_mutex_lock(&dl_mutex)) return 0;
	if (main_init() != 0) {
		if (pthread_mutex_unlock(&dl_mutex)) abort();
		return 0;
	}
	if (!file) {
		if (pthread_mutex_unlock(&dl_mutex)) abort();
		return MAIN_PROGRAM;
	}
	unsafe_assume_string_terminated(file);
	o = load_object(file, 0, 0);
	if (pthread_mutex_unlock(&dl_mutex)) abort();
	return o;
}

static int is_live(const struct dlobj *h)
{
	const struct dlobj *o;
	for (o = live_objects; o; o = o->next_live)
		if (o == h) return 1;
	return 0;
}

void *__plat_dlsym(void *__restrict handle, const char *__restrict name withtok(null_terminated))
{
	size_t n = strlen(name);
	char *mangled;
	void *p = 0;
	if (prepare_dl_mutex() || pthread_mutex_lock(&dl_mutex)) return 0;
	if (main_init() != 0) {
		if (pthread_mutex_unlock(&dl_mutex)) abort();
		return 0;
	}
	if (handle != MAIN_PROGRAM && !is_live(handle)) {
		seterr("dlsym: invalid handle");
		if (pthread_mutex_unlock(&dl_mutex)) abort();
		return 0;
	}
	mangled = malloc(n + 2);
	if (!mangled) {
		seterr("dlsym: out of memory");
		if (pthread_mutex_unlock(&dl_mutex)) abort();
		return 0;
	}
	mangled[0] = '_';
	memcpy(mangled + 1, name, n + 1);
	p = handle == MAIN_PROGRAM ? lookup_in(MAIN_PROGRAM, mangled) : lookup_tree(handle, mangled, 0);
	free(mangled);
	if (!p) seterr("dlsym: symbol not found: %s", name);
	if (pthread_mutex_unlock(&dl_mutex)) abort();
	return p;
}

int __plat_dlclose(void *handle)
{
	if (handle == MAIN_PROGRAM) return 0;
	if (prepare_dl_mutex() || pthread_mutex_lock(&dl_mutex)) return -1;
	if (!is_live(handle)) {
		seterr("dlclose: invalid handle");
		if (pthread_mutex_unlock(&dl_mutex)) abort();
		return -1;
	}
	unload_object(handle);
	if (pthread_mutex_unlock(&dl_mutex)) abort();
	return 0;
}

// NOLINTEND(misc-include-cleaner)
