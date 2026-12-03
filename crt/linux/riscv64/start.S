/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
	.text
	.globl _start
	.type _start, @function
_start:
	.option push
	.option norelax
	la gp, __global_pointer$
	.option pop
	mv a0, sp
	call __linux_start_main
	li a0, 127
	li a7, 94
	ecall
	.size _start, . - _start
	.section .note.GNU-stack,"",@progbits
