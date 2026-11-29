/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * The subset of the Mach-O format (<mach-o/loader.h>) the Darwin backend
 * reads at runtime: load commands, segments and sections of an image
 * that is already mapped.
 */
/* C library internals and platform ABI fields intentionally use the
 * implementation-reserved namespace so they cannot collide with users.
 */
// NOLINTBEGIN(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

#ifndef _SPICULE_DARWIN_MACHO_H
#define _SPICULE_DARWIN_MACHO_H

#include <stdint.h>

#define DW_MH_MAGIC_64 0xfeedfacfu
#define DW_LC_SEGMENT_64 0x19u
#define DW_LC_ID_DYLIB 0xdu
#define DW_LC_DYLD_INFO 0x22u
#define DW_LC_DYLD_INFO_ONLY 0x80000022u
#define DW_LC_DYLD_EXPORTS_TRIE 0x80000033u

#define DW_LC_SYMTAB 0x2u
#define DW_LC_LOAD_DYLIB 0xcu
#define DW_LC_LOAD_WEAK_DYLIB 0x80000018u
#define DW_LC_REEXPORT_DYLIB 0x8000001fu
#define DW_LC_LAZY_LOAD_DYLIB 0x20u
#define DW_LC_LOAD_UPWARD_DYLIB 0x80000023u
#define DW_LC_RPATH 0x8000001cu
#define DW_LC_CODE_SIGNATURE 0x1du
#define DW_LC_DYLD_CHAINED_FIXUPS 0x80000034u
#define DW_MH_DYLIB 6u
#define DW_MH_BUNDLE 8u
#define DW_FAT_MAGIC 0xcafebabeu
#define DW_CPU_TYPE_ARM64 0x0100000c
#define DW_CPU_TYPE_X86_64 0x01000007
#define DW_CPU_SUBTYPE_MASK 0x00ffffff
#define DW_CPU_SUBTYPE_ARM64E 2
#define DW_SG_READ_ONLY 0x10u
#define DW_S_MOD_INIT_FUNC_POINTERS 0x9u
#define DW_S_MOD_TERM_FUNC_POINTERS 0xau
#define DW_S_INIT_FUNC_OFFSETS 0x16u
#define DW_SECTION_TYPE 0x000000ffu
#define DW_S_THREAD_LOCAL_REGULAR 0x11u
#define DW_S_THREAD_LOCAL_ZEROFILL 0x12u
#define DW_S_THREAD_LOCAL_VARIABLES 0x13u

struct dw_mach_header_64 {
	uint32_t magic;
	int32_t cputype;
	int32_t cpusubtype;
	uint32_t filetype;
	uint32_t ncmds;
	uint32_t sizeofcmds;
	uint32_t flags;
	uint32_t reserved;
};

struct dw_load_command {
	uint32_t cmd;
	uint32_t cmdsize;
};

struct dw_segment_command_64 {
	uint32_t cmd;
	uint32_t cmdsize;
	char segname[16];
	uint64_t vmaddr;
	uint64_t vmsize;
	uint64_t fileoff;
	uint64_t filesize;
	int32_t maxprot;
	int32_t initprot;
	uint32_t nsects;
	uint32_t flags;
};

struct dw_section_64 {
	char sectname[16];
	char segname[16];
	uint64_t addr;
	uint64_t size;
	uint32_t offset;
	uint32_t align;
	uint32_t reloff;
	uint32_t nreloc;
	uint32_t flags;
	uint32_t reserved1;
	uint32_t reserved2;
	uint32_t reserved3;
};

struct dw_dylib_command {
	uint32_t cmd;
	uint32_t cmdsize;
	uint32_t name_offset;
	uint32_t timestamp;
	uint32_t current_version;
	uint32_t compatibility_version;
};

struct dw_linkedit_data_command {
	uint32_t cmd;
	uint32_t cmdsize;
	uint32_t dataoff;
	uint32_t datasize;
};

struct dw_rpath_command {
	uint32_t cmd;
	uint32_t cmdsize;
	uint32_t path_offset;
};
struct dw_fat_header {
	uint32_t magic;
	uint32_t nfat_arch;
};
struct dw_fat_arch {
	int32_t cputype;
	int32_t cpusubtype;
	uint32_t offset;
	uint32_t size;
	uint32_t align;
};
struct dw_dyld_chained_fixups_header {
	uint32_t fixups_version;
	uint32_t starts_offset;
	uint32_t imports_offset;
	uint32_t symbols_offset;
	uint32_t imports_count;
	uint32_t imports_format;
	uint32_t symbols_format;
};
struct dw_dyld_chained_starts_in_segment {
	uint32_t size;
	uint16_t page_size;
	uint16_t pointer_format;
	uint64_t segment_offset;
	uint32_t max_valid_pointer;
	uint16_t page_count;
	uint16_t page_start[];
};
struct dw_dyld_info_command {
	uint32_t cmd;
	uint32_t cmdsize;
	uint32_t rebase_off, rebase_size;
	uint32_t bind_off, bind_size;
	uint32_t weak_bind_off, weak_bind_size;
	uint32_t lazy_bind_off, lazy_bind_size;
	uint32_t export_off, export_size;
};

/* The program's own header: the static linker defines this symbol in
 * every MH_EXECUTE image. */
/* An image's export trie (<mach-o/loader.h> "Export trie"), the format
 * dyld reads; see src/internal/darwin/kimport.c. */
struct __darwin_trie {
	const unsigned char *start;
	const unsigned char *end;
	const unsigned char *image;
};

/* Locate the export trie of an image mapped with its segments at their
 * link-time distances from its header. 0, or -1 if it has none. */
int __darwin_trie_open(const struct dw_mach_header_64 *mh, struct __darwin_trie *t)
	__attribute__((nonnull(1, 2)));

/* The address `name` (with its leading underscore) is exported at, or
 * NULL if it is not, or is a re-export or resolver (which spicule's own
 * images never contain). */
void *__darwin_trie_lookup(const struct __darwin_trie *t, const char *name)
	__attribute__((nonnull(1, 2)));

extern const struct dw_mach_header_64 _mh_execute_header;
static inline const struct dw_mach_header_64 *__darwin_own_image(void)
{
	return &_mh_execute_header;
}

#endif

// NOLINTEND(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
