/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Runtime resolution of the libsystem_kernel imports listed in
 * darwin/kern.h -- see that header for why they cannot be link-time
 * imports.
 *
 * libsystem_kernel is found through dyld_all_image_infos, the structure
 * dyld publishes for debuggers (<mach-o/dyld_images.h>) and hands out via
 * task_info(TASK_DYLD_INFO). task_info and mach_task_self_ are the only
 * two link-time imports the library makes, and spicule defines neither
 * name. Each import is then looked up in the dylib's export trie (the
 * format dyld itself reads, <mach-o/loader.h> "Export trie"), whose
 * address follows from __LINKEDIT's vmaddr/fileoff and the image's slide
 * both for a standalone dylib and for one inside the shared cache.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <string.h>
#include "darwin/kern.h"
#include "darwin/macho.h"

extern __dw_kern_return_t task_info(__dw_mach_port_t task, int flavor,
                                    int *info, unsigned *count);

#define TASK_DYLD_INFO 17
#define EXPORT_SYMBOL_FLAGS_KIND_MASK 0x03u
#define EXPORT_SYMBOL_FLAGS_KIND_REGULAR 0x00u
#define EXPORT_SYMBOL_FLAGS_REEXPORT 0x08u
#define EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER 0x10u

static const char kernel_path[] = "/usr/lib/system/libsystem_kernel.dylib";

struct task_dyld_info {
	uint64_t all_image_info_addr;
	uint64_t all_image_info_size;
	int32_t all_image_info_format;
} __attribute__((packed, aligned(4)));

struct dyld_image_info {
	const void *load_address;
	const char *file_path;
	uintptr_t file_mod_date;
};

struct dyld_all_image_infos {
	uint32_t version;
	uint32_t info_array_count;
	const struct dyld_image_info *info_array;
};

static long missing_import(void)
{
	static int no_errno;
	int *e = __k_error ? __k_error() : &no_errno;
	*e = 78; /* Darwin ENOSYS */
	return -1;
}

static int no_error_slot_storage;
static int *no_error_slot(void)
{
	return &no_error_slot_storage;
}

#define SPICULE_DARWIN_K_DEF(ret, name, sym, params) ret (*__k_##name) params;
SPICULE_DARWIN_IMPORTS(SPICULE_DARWIN_K_DEF)
#undef SPICULE_DARWIN_K_DEF

static const unsigned char *read_uleb(const unsigned char *p, const unsigned char *end,
                                      uint64_t *out)
{
	uint64_t v = 0;
	unsigned shift = 0;
	for (;;) {
		unsigned char b;
		if (p >= end || shift > 63) return 0;
		b = *p++;
		v |= (uint64_t)(b & 0x7f) << shift;
		shift += 7;
		if (!(b & 0x80)) break;
	}
	*out = v;
	return p;
}

void *__darwin_trie_lookup(const struct __darwin_trie *t, const char *name)
{
	const unsigned char *node = t->start;
	const char *rest = name;
	unsigned hops = 0;
	for (;;) {
		uint64_t term_len, flags, addr;
		const unsigned char *p = read_uleb(node, t->end, &term_len);
		const unsigned char *children;
		unsigned nchildren, i;
		int advanced = 0;
		if (!p || term_len > (uint64_t)(t->end - p)) return 0;
		if (!*rest) {
			if (!term_len) return 0;
			p = read_uleb(p, t->end, &flags);
			if (!p) return 0;
			if (flags & (EXPORT_SYMBOL_FLAGS_REEXPORT | EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER))
				return 0;
			if ((flags & EXPORT_SYMBOL_FLAGS_KIND_MASK) != EXPORT_SYMBOL_FLAGS_KIND_REGULAR)
				return 0;
			if (!read_uleb(p, t->end, &addr)) return 0;
			return (void *)(uintptr_t)(t->image + addr);
		}
		children = p + term_len;
		if (children >= t->end) return 0;
		nchildren = *children++;
		for (i = 0; i < nchildren; i++) {
			const char *edge = (const char *)children;
			size_t elen = strnlen(edge, (size_t)(t->end - children));
			uint64_t off;
			children += elen + 1;
			children = read_uleb(children, t->end, &off);
			if (!children) return 0;
			if (elen && !strncmp(rest, edge, elen)) {
				if (off >= (uint64_t)(t->end - t->start)) return 0;
				rest += elen;
				node = t->start + off;
				advanced = 1;
				break;
			}
		}
		if (!advanced || ++hops > 4096) return 0;
	}
}

static int image_is_kernel(const struct dw_mach_header_64 *mh)
{
	const unsigned char *lc = (const unsigned char *)(mh + 1);
	uint32_t i;
	for (i = 0; i < mh->ncmds; i++) {
		const struct dw_load_command *c = (const struct dw_load_command *)lc;
		if (c->cmd == DW_LC_ID_DYLIB) {
			const struct dw_dylib_command *d = (const struct dw_dylib_command *)c;
			return !strcmp((const char *)c + d->name_offset, kernel_path);
		}
		lc += c->cmdsize;
	}
	return 0;
}

int __darwin_trie_open(const struct dw_mach_header_64 *mh, struct __darwin_trie *t)
{
	const unsigned char *lc = (const unsigned char *)(mh + 1);
	uint64_t text_vmaddr = 0, le_vmaddr = 0, le_fileoff = 0;
	uint32_t off = 0, size = 0, i;
	int have_text = 0, have_le = 0;
	for (i = 0; i < mh->ncmds; i++) {
		const struct dw_load_command *c = (const struct dw_load_command *)lc;
		if (c->cmd == DW_LC_SEGMENT_64) {
			const struct dw_segment_command_64 *s = (const struct dw_segment_command_64 *)c;
			if (!strcmp(s->segname, "__TEXT")) {
				text_vmaddr = s->vmaddr;
				have_text = 1;
			} else if (!strcmp(s->segname, "__LINKEDIT")) {
				le_vmaddr = s->vmaddr;
				le_fileoff = s->fileoff;
				have_le = 1;
			}
		} else if (c->cmd == DW_LC_DYLD_EXPORTS_TRIE) {
			const struct dw_linkedit_data_command *d = (const struct dw_linkedit_data_command *)c;
			off = d->dataoff;
			size = d->datasize;
		} else if (c->cmd == DW_LC_DYLD_INFO || c->cmd == DW_LC_DYLD_INFO_ONLY) {
			const struct dw_dyld_info_command *d = (const struct dw_dyld_info_command *)c;
			off = d->export_off;
			size = d->export_size;
		}
		lc += c->cmdsize;
	}
	if (!have_text || !have_le || !size || off < le_fileoff) return -1;
	t->image = (const unsigned char *)mh;
	t->start = t->image - text_vmaddr + le_vmaddr + (off - le_fileoff);
	t->end = t->start + size;
	return 0;
}

static const struct dw_mach_header_64 *find_kernel(void)
{
	struct task_dyld_info info;
	unsigned count = sizeof info / sizeof(int);
	const struct dyld_all_image_infos *all;
	uint32_t i;
	if (task_info(mach_task_self_, TASK_DYLD_INFO, (int *)&info, &count) != 0) return 0;
	all = (const struct dyld_all_image_infos *)(uintptr_t)info.all_image_info_addr;
	if (!all || !all->info_array) return 0;
	for (i = 0; i < all->info_array_count; i++) {
		const struct dw_mach_header_64 *mh = all->info_array[i].load_address;
		const char *path = all->info_array[i].file_path;
		if (mh && path && !strcmp(path, kernel_path) && mh->magic == DW_MH_MAGIC_64 &&
		    image_is_kernel(mh))
			return mh;
	}
	return 0;
}

int __darwin_kimport_init(void)
{
	const struct dw_mach_header_64 *mh = find_kernel();
	struct __darwin_trie trie;
	int ok = mh && __darwin_trie_open(mh, &trie) == 0;
#define SPICULE_DARWIN_K_RESOLVE(ret, name, sym, params) \
	{ \
		void *p = ok ? __darwin_trie_lookup(&trie, sym) : 0; \
		__k_##name = p ? (ret (*) params)p : (ret (*) params)(void *)missing_import; \
	}
	SPICULE_DARWIN_IMPORTS(SPICULE_DARWIN_K_RESOLVE)
#undef SPICULE_DARWIN_K_RESOLVE
	if (__k_error == (int *(*)(void))(void *)missing_import) __k_error = no_error_slot;
	return ok ? 0 : -1;
}

// NOLINTEND(misc-include-cleaner)
