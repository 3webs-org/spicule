/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * The kernel supplies a stack beginning with argc and no return address.
 * Pass that stack to the C startup without a compiler-generated frame.
 */

__asm__(
	".text\n"
	".globl _start\n"
	".type _start, @function\n"
	"_start:\n"
	"xor %ebp, %ebp\n"
	"mov %rsp, %rdi\n"
	"and $-16, %rsp\n"
	"call __linux_start_main\n"
	/* Exit if the non-returning C startup unexpectedly returns. */
	"xor %edi, %edi\n"
	"mov $231, %eax\n"
	"syscall\n"
	".size _start, . - _start\n"
);
