/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef _SPICULE_LINUX_ARM_SYSCALL_H
#define _SPICULE_LINUX_ARM_SYSCALL_H

/* ARM EABI uses r7 for the syscall number. The caller supplies any padding
 * needed to align a 64-bit argument to an even register pair. */
static inline long raw_syscall(long number, long arg0, long arg1, long arg2,
                               long arg3, long arg4, long arg5)
{
	register long r0 __asm__("r0") = arg0;
	register long r1 __asm__("r1") = arg1;
	register long r2 __asm__("r2") = arg2;
	register long r3 __asm__("r3") = arg3;
	register long r4 __asm__("r4") = arg4;
	register long r5 __asm__("r5") = arg5;
	register long r7 __asm__("r7") = number;
	__asm__ volatile("svc #0" : "+r"(r0)
	                 : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5), "r"(r7)
	                 : "cc", "memory");
	return r0;
}
#endif
