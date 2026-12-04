/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

/* Linux exposes the vDSO image through AT_SYSINFO_EHDR. Match the symbol
 * version as well as its name because the structure written by the clock
 * varies by ABI. The i386 time64 entry is distinct from its legacy one. */
#if defined(__aarch64__)
static const char vdso_clock_name[] = "__kernel_clock_gettime";
static const char vdso_clock_version[] = "LINUX_2.6.39";
#define VDSO_ELF_MACHINE 183
#elif defined(__riscv) && __riscv_xlen == 64
static const char vdso_clock_name[] = "__vdso_clock_gettime";
static const char vdso_clock_version[] = "LINUX_4.15";
#define VDSO_ELF_MACHINE 243
#elif defined(__i386__)
static const char vdso_clock_name[] = "__vdso_clock_gettime64";
static const char vdso_clock_version[] = "LINUX_2.6";
#define VDSO_ELF_MACHINE 3
#else
static const char vdso_clock_name[] = "__vdso_clock_gettime";
static const char vdso_clock_version[] = "LINUX_2.6";
#define VDSO_ELF_MACHINE 62
#endif

struct vdso_image {
	const unsigned char *base;
	uintptr_t address;
	size_t size;
};

struct vdso_verdef {
	uint16_t version, flags, index, count;
	uint32_t hash, aux, next;
};

struct vdso_verdaux {
	uint32_t name, next;
};

typedef int (*vdso_clock_fn)(int, linux_clock_timespec *);
static vdso_clock_fn vdso_clock;

static const void *vdso_data(struct vdso_image image, uintptr_t address,
	size_t size, size_t align) __attribute__((pure));
static const void *vdso_data(struct vdso_image image, uintptr_t address,
	size_t size, size_t align)
{
	uintptr_t offset;
	if (address < image.address) return 0;
	offset = address - image.address;
	if (offset > image.size || size > image.size - offset ||
	    offset > UINTPTR_MAX - (uintptr_t)image.base ||
	    ((uintptr_t)image.base + offset) % align) return 0;
	return image.base + offset;
}

static int vdso_string_matches(const char *strings, size_t size, size_t offset,
	const char *name, size_t name_size) __attribute__((pure));
static int vdso_string_matches(const char *strings, size_t size, size_t offset,
	const char *name, size_t name_size)
{
	return offset < size && name_size <= size - offset &&
		memcmp(strings + offset, name, name_size) == 0;
}

static unsigned int vdso_version(struct vdso_image image, uintptr_t address,
	size_t count, const char *strings, size_t strsize) __attribute__((pure));
static unsigned int vdso_version(struct vdso_image image, uintptr_t address,
	size_t count, const char *strings, size_t strsize)
{
	for (size_t i = 0; i < count; i++) {
		const struct vdso_verdef *def = vdso_data(image, address,
			sizeof *def, __alignof__(*def));
		const struct vdso_verdaux *aux;
		if (!def || !def->aux || def->aux > UINTPTR_MAX - address)
			return 0;
		aux = vdso_data(image, address + def->aux, sizeof *aux,
			__alignof__(*aux));
		if (aux && def->version == 1 && def->count && def->index > 1 &&
		    vdso_string_matches(strings, strsize, aux->name,
		    vdso_clock_version, sizeof vdso_clock_version))
			return def->index;
		if (!def->next || def->next > UINTPTR_MAX - address) break;
		address += def->next;
	}
	return 0;
}

/* GNU hash tables exclude symbols below symoffset and sort the rest into
 * adjacent bucket chains. Finish the last occupied bucket to find the
 * symbol count when the vDSO has no SysV hash table. */
static size_t vdso_gnu_symcount(struct vdso_image image, uintptr_t address) __attribute__((pure));
static size_t vdso_gnu_symcount(struct vdso_image image, uintptr_t address)
{
	const uint32_t *header = vdso_data(image, address, 4 * sizeof *header,
		__alignof__(*header));
	const uint32_t *buckets, *chains;
	size_t available, offset, max_chain, last = 0;

	if (!header || !header[0] || !header[2]) return 0;
	available = image.size - (address - image.address);
	offset = 4 * sizeof *header;
	if (header[2] > (available - offset) / sizeof(uintptr_t)) return 0;
	offset += header[2] * sizeof(uintptr_t);
	if (header[0] > (available - offset) / sizeof *buckets) return 0;
	buckets = vdso_data(image, address + offset,
		header[0] * sizeof *buckets, __alignof__(*buckets));
	if (!buckets) return 0;
	for (size_t i = 0; i < header[0]; i++)
		if (buckets[i] > last) last = buckets[i];
	if (!last || last < header[1]) return 0;

	offset += header[0] * sizeof *buckets;
	max_chain = (available - offset) / sizeof *chains;
	chains = vdso_data(image, address + offset, max_chain * sizeof *chains,
		__alignof__(*chains));
	if (!chains) return 0;
	for (size_t i = last - header[1]; i < max_chain; i++)
		if (chains[i] & 1)
			return i < SIZE_MAX - header[1] ? i + header[1] + 1 : 0;
	return 0;
}

static vdso_clock_fn vdso_find_clock(const Elf_Ehdr *eh, size_t page_size)
{
	struct vdso_image image;
	const Elf_Phdr *phdr, *load = 0, *dynamic = 0;
	const Elf_Dyn *dyn;
	const Elf_Sym *symbols;
	const uint16_t *versions;
	const uint32_t *hash;
	const char *strings;
	uintptr_t hash_addr = 0, gnu_hash_addr = 0, sym_addr = 0, str_addr = 0;
	uintptr_t versym_addr = 0, verdef_addr = 0;
	size_t strsize = 0, syment = 0, verdef_count = 0, nsyms, ndyn;
	unsigned int version;
	size_t i;

	/* The kernel provides the ELF header in the first mapped page.
	 * Verify the program table fits there before reading its entries. */
	if (page_size < sizeof *eh || (uintptr_t)eh % __alignof__(*eh) ||
	    eh->e_ident[0] != 0x7f || eh->e_ident[1] != 'E' ||
	    eh->e_ident[2] != 'L' || eh->e_ident[3] != 'F' ||
	    eh->e_ident[4] != (sizeof(uintptr_t) == 8 ? 2 : 1) ||
	    eh->e_ident[5] != 1 || eh->e_type != 3 ||
	    eh->e_machine != VDSO_ELF_MACHINE ||
	    eh->e_phentsize != sizeof *phdr || eh->e_phoff < sizeof *eh ||
	    eh->e_phoff > page_size ||
	    eh->e_phnum > (page_size - eh->e_phoff) / sizeof *phdr ||
	    eh->e_phoff % __alignof__(*phdr))
		return 0;
	phdr = (const void *)((const unsigned char *)eh + eh->e_phoff);

	/* The Linux vDSOs for these architectures have one read/execute load
	 * segment starting at file offset zero, plus a PT_DYNAMIC inside it. */
	for (i = 0; i < eh->e_phnum; i++) {
		if (phdr[i].p_type == 1 && phdr[i].p_offset == 0 &&
		    (phdr[i].p_flags & 5) == 5)
			load = &phdr[i];
		if (phdr[i].p_type == 2) dynamic = &phdr[i];
	}
	if (!load || !dynamic || load->p_filesz < sizeof *eh ||
	    load->p_filesz > load->p_memsz ||
	    load->p_filesz > UINTPTR_MAX - (uintptr_t)eh ||
	    load->p_filesz > UINTPTR_MAX - load->p_vaddr)
		return 0;

	image = (struct vdso_image){(const unsigned char *)eh, load->p_vaddr, load->p_filesz};
	dyn = vdso_data(image, dynamic->p_vaddr, dynamic->p_filesz, __alignof__(*dyn));
	if (!dyn) return 0;
	ndyn = dynamic->p_filesz / sizeof *dyn;
	for (i = 0; i < ndyn && dyn[i].d_tag; i++) {
		switch (dyn[i].d_tag) {
		case 4: hash_addr = dyn[i].d_val; break;        /* DT_HASH */
		case 5: str_addr = dyn[i].d_val; break;         /* DT_STRTAB */
		case 6: sym_addr = dyn[i].d_val; break;         /* DT_SYMTAB */
		case 10: strsize = dyn[i].d_val; break;         /* DT_STRSZ */
		case 11: syment = dyn[i].d_val; break;          /* DT_SYMENT */
		case 0x6ffffef5: gnu_hash_addr = dyn[i].d_val; break; /* DT_GNU_HASH */
		case 0x6ffffff0: versym_addr = dyn[i].d_val; break; /* DT_VERSYM */
		case 0x6ffffffc: verdef_addr = dyn[i].d_val; break; /* DT_VERDEF */
		case 0x6ffffffd: verdef_count = dyn[i].d_val; break; /* DT_VERDEFNUM */
		}
	}
	if (i == ndyn || (!hash_addr && !gnu_hash_addr) || !sym_addr || !str_addr || !strsize ||
	    !versym_addr || !verdef_addr || syment != sizeof *symbols)
		return 0;
	hash = hash_addr ? vdso_data(image, hash_addr, 2 * sizeof *hash, __alignof__(*hash)) : 0;
	strings = vdso_data(image, str_addr, strsize, 1);
	if (!strings) return 0;
	nsyms = hash ? hash[1] : vdso_gnu_symcount(image, gnu_hash_addr);
	if (!nsyms || nsyms > image.size / sizeof *symbols) return 0;
	symbols = vdso_data(image, sym_addr, nsyms * sizeof *symbols, __alignof__(*symbols));
	versions = vdso_data(image, versym_addr, nsyms * sizeof *versions, __alignof__(*versions));
	version = vdso_version(image, verdef_addr, verdef_count, strings, strsize);
	if (!symbols || !versions || !version) return 0;
	for (i = 1; i < nsyms; i++) {
		if (versions[i] != version || !symbols[i].st_shndx ||
		    (symbols[i].st_info & 15) != 2 ||
		    !vdso_string_matches(strings, strsize, symbols[i].st_name,
		    vdso_clock_name, sizeof vdso_clock_name))
			continue;
		return (vdso_clock_fn)vdso_data(image, symbols[i].st_value, 1, 1);
	}
	return 0;
}

void linux_vdso_init(const long *auxv)
{
	const Elf_Ehdr *eh = 0;
	size_t page_size = 0;
	for (; auxv[0]; auxv += 2) {
		if (auxv[0] == 6) page_size = (size_t)auxv[1]; /* AT_PAGESZ */
		if (auxv[0] == 33) eh = (const Elf_Ehdr *)(uintptr_t)auxv[1]; /* AT_SYSINFO_EHDR */
	}
	vdso_clock = eh ? vdso_find_clock(eh, page_size) : 0;
}
