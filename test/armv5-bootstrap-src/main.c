/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

/* A Linux initramfs entry for the experimental ARMv5TE bootstrap.
 * Verify real executable TLS relocations and both TLS template sections
 * before the full platform backends can be linked. */
#include "linux/arm_syscall.h"
#include "linux/tls.h"

#include <setjmp.h>

int setjmp(jmp_buf) __attribute__((returns_twice));

struct elf32_phdr {
	unsigned type, offset, vaddr, paddr, filesz, memsz, flags, align;
};

static __thread int initialized __attribute__((aligned(32))) = 29;
static __thread int zeroed;

static int exercise_tls(long *stack)
{
	long *aux = stack + 1 + stack[0] + 1;
	struct elf32_phdr *phdr = 0;
	unsigned phnum = 0;
	void *first, *second;

	while (*aux++) {}
	for (; aux[0]; aux += 2) {
		if (aux[0] == 3) phdr = (void *)aux[1];
		if (aux[0] == 5) phnum = (unsigned)aux[1];
	}
	if (!phdr) return 0;
	for (unsigned i = 0; i < phnum; i++) {
		if (phdr[i].type != 7) continue;
		__spicule_linux_tls_layout = (struct spicule_linux_tls_layout){
			phdr[i].vaddr, phdr[i].filesz, phdr[i].memsz, phdr[i].align
		};
		break;
	}
	if (!__spicule_linux_tls_layout.vaddr) return 0;
	first = __spicule_linux_tls_block_create();
	if (!first || __spicule_linux_arm_set_tls(first)) return 0;
	if (initialized != 29 || zeroed != 0) return 0;
	initialized = 41;
	zeroed = 12;
	second = __spicule_linux_tls_block_create();
	if (!second || __spicule_linux_arm_set_tls(second)) return 0;
	if (initialized != 29 || zeroed != 0) return 0;
	if (__spicule_linux_arm_set_tls(first)) return 0;
	return initialized == 41 && zeroed == 12;
}

void __linux_start_main(long *stack)
{
	static const char okay[] = "ARMv5 Linux launcher, setjmp and TLS passed\n";
	static const char fail[] = "ARMv5 bootstrap failed\n";
	jmp_buf buf;
	int valid = stack[0] == 1 && ((char **)(stack + 1))[0] && !stack[2];

	switch (setjmp(buf)) {
	case 0: longjmp(buf, 9);
	case 9: break;
	default: valid = 0; break;
	}
	if (!exercise_tls(stack)) valid = 0;
	if (raw_syscall(20, 0, 0, 0, 0, 0, 0) != 1) valid = 0;
	if (valid)
		raw_syscall(4, 1, (long)okay, sizeof okay - 1, 0, 0, 0);
	else
		raw_syscall(4, 2, (long)fail, sizeof fail - 1, 0, 0, 0);
	raw_syscall(88, 0xfee1deadL, 0x28121969, 0x01234567, 0, 0, 0);
	for (;;) raw_syscall(29, 0, 0, 0, 0, 0, 0);
}
