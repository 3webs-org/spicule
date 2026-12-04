/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * The kernel supplies a stack beginning with argc and no return address.
 * Pass that stack to the C startup without a compiler-generated frame.
 */

__asm__(
	".text\n"
	".globl _start\n"
	".type _start, %function\n"
	"_start:\n"
	"mov x0, sp\n"
	"and sp, x0, #-16\n"
	"bl __linux_start_main\n"
	/* Exit if the non-returning C startup unexpectedly returns. */
	"mov x0, #0\n"
	"mov x8, #94\n"
	"svc #0\n"
	".size _start, . - _start\n"
);
