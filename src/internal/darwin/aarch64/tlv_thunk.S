/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * __darwin_tlv_get_addr(desc): the thread-local variable thunk that
 * src/internal/darwin/tlv.c installs in every descriptor, the program's
 * own and those of every image src/dlfcn/darwin/plat_dlfcn.c loads.
 * clang calls it with the descriptor in x0 and assumes every register
 * except x0, x16, x17 and lr survives the call (LLVM's
 * CSR_Darwin_AArch64_TLS), so the fast path touches only those plus x1,
 * which it saves on the stack, and the slow path, which allocates in C,
 * saves x1-x15 and all of q0-q31 around the call. x18 is Darwin's
 * reserved platform register and is never touched.
 *
 * Fast path: this thread's block vector -- __darwin_tlv_main_vec on the
 * main thread (recognized by its TSD base), TSD[DW_TSD_SLOT_TLV] on a
 * thread spicule created -- holds its capacity in word 0 and module
 * desc->key's block in word key + 1. Return block + desc->offset.
 */
#include "asm.h"

	.text
	.globl SYM(__darwin_tlv_get_addr)
	.p2align 2
SYM(__darwin_tlv_get_addr):
	mrs	x17, TPIDRRO_EL0
	and	x17, x17, #~7
	adrp	x16, SYM(__darwin_tlv_main_tsd)@PAGE
	ldr	x16, [x16, SYM(__darwin_tlv_main_tsd)@PAGEOFF]
	cmp	x16, x17
	b.ne	1f
	adrp	x17, SYM(__darwin_tlv_main_vec)@PAGE
	ldr	x17, [x17, SYM(__darwin_tlv_main_vec)@PAGEOFF]
	b	2f
1:
	ldr	x17, [x17, #(767 * 8)]	/* DW_TSD_SLOT_TLV */
2:
	cbz	x17, 3f
	ldr	x16, [x17]
	str	x1, [sp, #-16]!
	ldr	x1, [x0, #8]
	cmp	x1, x16
	b.hs	4f
	add	x17, x17, x1, lsl #3
	ldr	x1, [sp], #16
	ldr	x17, [x17, #8]
	cbz	x17, 3f
	ldr	x16, [x0, #16]
	add	x0, x17, x16
	ret
4:
	ldr	x1, [sp], #16
3:
	stp	x29, x30, [sp, #-16]!
	mov	x29, sp
	sub	sp, sp, #640
	stp	x1, x2, [sp, #0]
	stp	x3, x4, [sp, #16]
	stp	x5, x6, [sp, #32]
	stp	x7, x8, [sp, #48]
	stp	x9, x10, [sp, #64]
	stp	x11, x12, [sp, #80]
	stp	x13, x14, [sp, #96]
	str	x15, [sp, #112]
	stp	q0, q1, [sp, #128]
	stp	q2, q3, [sp, #160]
	stp	q4, q5, [sp, #192]
	stp	q6, q7, [sp, #224]
	stp	q8, q9, [sp, #256]
	stp	q10, q11, [sp, #288]
	stp	q12, q13, [sp, #320]
	stp	q14, q15, [sp, #352]
	stp	q16, q17, [sp, #384]
	stp	q18, q19, [sp, #416]
	stp	q20, q21, [sp, #448]
	stp	q22, q23, [sp, #480]
	stp	q24, q25, [sp, #512]
	stp	q26, q27, [sp, #544]
	stp	q28, q29, [sp, #576]
	stp	q30, q31, [sp, #608]
	bl	SYM(__darwin_tlv_slow)
	ldp	x1, x2, [sp, #0]
	ldp	x3, x4, [sp, #16]
	ldp	x5, x6, [sp, #32]
	ldp	x7, x8, [sp, #48]
	ldp	x9, x10, [sp, #64]
	ldp	x11, x12, [sp, #80]
	ldp	x13, x14, [sp, #96]
	ldr	x15, [sp, #112]
	ldp	q0, q1, [sp, #128]
	ldp	q2, q3, [sp, #160]
	ldp	q4, q5, [sp, #192]
	ldp	q6, q7, [sp, #224]
	ldp	q8, q9, [sp, #256]
	ldp	q10, q11, [sp, #288]
	ldp	q12, q13, [sp, #320]
	ldp	q14, q15, [sp, #352]
	ldp	q16, q17, [sp, #384]
	ldp	q18, q19, [sp, #416]
	ldp	q20, q21, [sp, #448]
	ldp	q22, q23, [sp, #480]
	ldp	q24, q25, [sp, #512]
	ldp	q26, q27, [sp, #544]
	ldp	q28, q29, [sp, #576]
	ldp	q30, q31, [sp, #608]
	add	sp, sp, #640
	ldp	x29, x30, [sp], #16
	ret
