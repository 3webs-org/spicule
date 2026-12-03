/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

.syntax unified
.arm
.section .text.sigsetjmp,"ax",%progbits
.globl sigsetjmp
.type sigsetjmp, %function
sigsetjmp:
	push {r0, lr}
	bl __sigsetjmp_save
	pop {r0, lr}
	b setjmp
.size sigsetjmp, .-sigsetjmp

.section .text.setjmp,"ax",%progbits
.globl setjmp, _setjmp
.type setjmp, %function
.type _setjmp, %function
setjmp:
_setjmp:
	stmia r0, {r4-r11, sp, lr}
	mov r0, #0
	bx lr
.size setjmp, .-setjmp
.size _setjmp, .-_setjmp

.section .text.siglongjmp,"ax",%progbits
.globl siglongjmp
.type siglongjmp, %function
siglongjmp:
	push {r0, r1}
	bl __siglongjmp_restore
	pop {r0, r1}
	b longjmp
.size siglongjmp, .-siglongjmp

.section .text.longjmp,"ax",%progbits
.globl longjmp, _longjmp
.type longjmp, %function
.type _longjmp, %function
longjmp:
_longjmp:
	ldmia r0, {r4-r11, sp, lr}
	movs r0, r1
	moveq r0, #1
	bx lr
.size longjmp, .-longjmp
.size _longjmp, .-_longjmp
.section .note.GNU-stack,"",%progbits
