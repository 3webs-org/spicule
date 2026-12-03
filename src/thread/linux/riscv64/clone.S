/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
	.text
	.globl __spicule_linux_clone
	.type __spicule_linux_clone, @function
__spicule_linux_clone:
	andi a1, a1, -16
	addi a1, a1, -16
	sd a0, 0(a1)
	sd a3, 8(a1)
	mv a0, a2
	li a2, 0
	mv a3, a4
	li a4, 0
	li a7, 220
	ecall
	beqz a0, 1f
	ret
1:
	ld t0, 0(sp)
	ld a0, 8(sp)
	addi sp, sp, 16
	jalr t0
	li a7, 93
	ecall
	.size __spicule_linux_clone, . - __spicule_linux_clone
	.section .note.GNU-stack,"",@progbits
