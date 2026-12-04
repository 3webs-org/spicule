/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

.text
.globl __sig_call_on_altstack
.type __sig_call_on_altstack, @function
/* a0 is the aligned stack top, a1 the function, a2 its argument. */
__sig_call_on_altstack:
	addi sp, sp, -16
	sd s0, 0(sp)
	sd ra, 8(sp)
	mv s0, sp
	mv sp, a0
	mv a0, a2
	jalr a1
	mv sp, s0
	ld s0, 0(sp)
	ld ra, 8(sp)
	addi sp, sp, 16
	ret
.size __sig_call_on_altstack, .-__sig_call_on_altstack
.section .note.GNU-stack,"",@progbits
