/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * The kernel supplies a stack beginning with argc and no return address.
 * Pass that stack to the C startup without a compiler-generated frame.
 * Reserve padding before pushing the argument to align the call site.
 */

__asm__(
	".text\n"
	".globl _start\n"
	".type _start, @function\n"
	"_start:\n"
	"xor %ebp, %ebp\n"
	"mov %esp, %eax\n"
	"and $-16, %esp\n"
	"sub $12, %esp\n"
	"push %eax\n"
	"call __linux_start_main\n"
	/* Exit if the non-returning C startup unexpectedly returns. */
	"xor %ebx, %ebx\n"
	"mov $1, %eax\n"
	"int $0x80\n"
	".size _start, . - _start\n"
);
