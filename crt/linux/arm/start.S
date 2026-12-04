/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

.syntax unified
.arm
.text
.globl _start
.type _start, %function
_start:
	mov r0, sp
	bic sp, sp, #7
	bl __linux_start_main
	mov r0, #127
	mov r7, #248
	svc #0
.size _start, .-_start
.section .note.GNU-stack,"",%progbits
