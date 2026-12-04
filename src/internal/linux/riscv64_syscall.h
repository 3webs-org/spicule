/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

/* Implementation-reserved names keep this header out of the caller namespace. */
// NOLINTBEGIN(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
#ifndef _SPICULE_LINUX_RISCV64_SYSCALL_H
#define _SPICULE_LINUX_RISCV64_SYSCALL_H

/* Linux uses a7 for the syscall number and a0 through a5 for arguments.
 * Preserve the kernel's raw return value for each caller's errno policy. */
static inline long raw_syscall(long number, long arg0, long arg1, long arg2,
                               long arg3, long arg4, long arg5)
{
	register long a0 __asm__("a0") = arg0;
	register long a1 __asm__("a1") = arg1;
	register long a2 __asm__("a2") = arg2;
	register long a3 __asm__("a3") = arg3;
	register long a4 __asm__("a4") = arg4;
	register long a5 __asm__("a5") = arg5;
	register long a7 __asm__("a7") = number;
	__asm__ volatile("ecall" : "+r"(a0)
	                 : "r"(a1), "r"(a2), "r"(a3), "r"(a4), "r"(a5), "r"(a7)
	                 : "memory");
	return a0;
}
#endif

// NOLINTEND(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
