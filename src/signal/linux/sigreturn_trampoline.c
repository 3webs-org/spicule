/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

#if !defined(__riscv) || __riscv_xlen != 64
/* The handler returns here with the kernel's signal frame at SP.
 * rt_sigreturn reads that frame directly. Define the entry at file
 * scope so the compiler cannot add a prologue or C unwind metadata.
 * GCC for AArch64 does not support naked C functions. */
/* Select the string before entering the asm argument list. */
#if defined(__aarch64__)
#define SIGRETURN_INSTRUCTIONS \
	"\tmov x8, #139\n" \
	"\tsvc #0\n" \
	"1:\tb 1b\n"
#elif defined(__x86_64__)
#define SIGRETURN_INSTRUCTIONS \
	"\tmov $15, %rax\n" \
	"\tsyscall\n" \
	"1:\tjmp 1b\n"
#elif defined(__i386__)
#define SIGRETURN_INSTRUCTIONS \
	"\tmovl $173, %eax\n" \
	"\tint $0x80\n" \
	"1:\tjmp 1b\n"
#else
#error "sigreturn trampoline: unsupported Linux architecture"
#endif

__asm__(
	".text\n"
	".p2align 2\n"
	".globl __spicule_sigreturn_trampoline\n"
	".type __spicule_sigreturn_trampoline, %function\n"
	"__spicule_sigreturn_trampoline:\n"
	SIGRETURN_INSTRUCTIONS
	".size __spicule_sigreturn_trampoline, .-__spicule_sigreturn_trampoline\n"
);
#else
/* RV64 receives its signal return entry from the kernel vDSO. */
#endif
