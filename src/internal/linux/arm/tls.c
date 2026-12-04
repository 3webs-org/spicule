/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

#include <stddef.h>
#include "linux/arm_syscall.h"
#include "linux/tls.h"
#include "unsafe_pointer.h"

#define SYS_mmap2 192
#define ARM_NR_set_tls 0x0f0005
#define PROT_READ_WRITE 3
#define MAP_PRIVATE_ANONYMOUS 0x22

struct spicule_linux_tls_layout __spicule_linux_tls_layout;

void *__spicule_linux_tls_block_create(void)
{
	const struct spicule_linux_tls_layout *layout = &__spicule_linux_tls_layout;
	unsigned long alignment = 2 * sizeof(void *);
	unsigned long length, mapping;
	unsigned char *base, *data;
	const unsigned char *image;
	unsigned long i;

	if (layout->align > alignment) alignment = layout->align;
	if ((alignment & (alignment - 1)) || alignment > (unsigned long)-1 / 2 ||
	    layout->memsz > (unsigned long)-1 - alignment * 2 ||
	    layout->filesz > layout->memsz) return NULL;
	length = layout->memsz + alignment * 2;
	mapping = (unsigned long)raw_syscall(SYS_mmap2, 0, (long)length,
		PROT_READ_WRITE, MAP_PRIVATE_ANONYMOUS, -1L, 0);
	if (mapping >= (unsigned long)-4095L) return NULL;

	/* The linker uses an aligned TCB of at least two pointer words
	 * before the PT_TLS data. The mapping starts zeroed, including .tbss. */
	base = unsafe_assume_valid_pointer((unsigned char *)
		((mapping + alignment - 1) & ~(alignment - 1)));
	data = base + alignment;
	if (layout->filesz) {
		/* The caller records the mapped ELF PT_TLS image from auxv. */
		image = unsafe_assume_valid_pointer((const unsigned char *)layout->vaddr);
		for (i = 0; i < layout->filesz; i++) data[i] = image[i];
	}
	return base;
}

int __spicule_linux_arm_set_tls(void *tp)
{
	return (int)raw_syscall(ARM_NR_set_tls, (long)tp, 0, 0, 0, 0, 0);
}
