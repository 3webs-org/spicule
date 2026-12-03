/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

/* The libc-internal symbol is reserved against application collision. */
// NOLINTBEGIN(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
void __spicule_sigreturn_trampoline(void);

/* The signal handler returns here with the kernel's signal frame at SP.
 * rt_sigreturn reads that frame directly. The trampoline must have no C
 * prologue, epilogue, or call, even in an unoptimized build. */
__attribute__((__naked__))
void __spicule_sigreturn_trampoline(void)
{
#if defined(__aarch64__)
	__asm__ volatile("mov x8, #139\n\t"
	                 "svc #0\n"
	                 "1: b 1b");
#elif defined(__x86_64__)
	__asm__ volatile("mov $15, %rax\n\t"
	                 "syscall\n"
	                 "1: jmp 1b");
#elif defined(__i386__)
	__asm__ volatile("movl $173, %eax\n\t"
	                 "int $0x80\n"
	                 "1: jmp 1b");
#else
#error "sigreturn trampoline: unsupported Linux architecture"
#endif
}
// NOLINTEND(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
