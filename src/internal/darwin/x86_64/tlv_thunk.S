/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * __darwin_tlv_get_addr(desc), x86_64: the counterpart of
 * darwin/aarch64/tlv_thunk.S; see that file and darwin/tlv.c. clang
 * calls it with the descriptor in %rdi and assumes every register except
 * %rax, %rdi and the flags survives (LLVM's CSR_64_TLS_Darwin), so the
 * fast path uses %rax and a saved %rsi, and the slow path saves the
 * remaining caller-saved general registers and %xmm0-15 around the C
 * call.
 *
 * Fast path: this thread's block vector -- __darwin_tlv_main_vec on the
 * main thread, recognized by %gs:0 (darwin/tsd.h's DW_TSD_SLOT_SELF),
 * else %gs:[DW_TSD_SLOT_TLV] of the array spicule installed -- holds its
 * capacity in word 0 and module desc->key's block in word key + 1.
 */
#include "asm.h"

	.text
	.globl SYM(__darwin_tlv_get_addr)
	.p2align 4
SYM(__darwin_tlv_get_addr):
	movq	%gs:0, %rax
	cmpq	SYM(__darwin_tlv_main_tsd)(%rip), %rax
	jne	1f
	movq	SYM(__darwin_tlv_main_vec)(%rip), %rax
	jmp	2f
1:
	movq	%gs:(767 * 8), %rax	/* DW_TSD_SLOT_TLV */
2:
	testq	%rax, %rax
	jz	3f
	pushq	%rsi
	movq	8(%rdi), %rsi
	cmpq	(%rax), %rsi
	jae	4f
	movq	8(%rax,%rsi,8), %rax
	popq	%rsi
	testq	%rax, %rax
	jz	3f
	addq	16(%rdi), %rax
	ret
4:
	popq	%rsi
3:
	pushq	%rbp
	movq	%rsp, %rbp
	subq	$320, %rsp
	movq	%rcx, 0(%rsp)
	movq	%rdx, 8(%rsp)
	movq	%rsi, 16(%rsp)
	movq	%r8, 24(%rsp)
	movq	%r9, 32(%rsp)
	movq	%r10, 40(%rsp)
	movq	%r11, 48(%rsp)
	movdqu	%xmm0, 64(%rsp)
	movdqu	%xmm1, 80(%rsp)
	movdqu	%xmm2, 96(%rsp)
	movdqu	%xmm3, 112(%rsp)
	movdqu	%xmm4, 128(%rsp)
	movdqu	%xmm5, 144(%rsp)
	movdqu	%xmm6, 160(%rsp)
	movdqu	%xmm7, 176(%rsp)
	movdqu	%xmm8, 192(%rsp)
	movdqu	%xmm9, 208(%rsp)
	movdqu	%xmm10, 224(%rsp)
	movdqu	%xmm11, 240(%rsp)
	movdqu	%xmm12, 256(%rsp)
	movdqu	%xmm13, 272(%rsp)
	movdqu	%xmm14, 288(%rsp)
	movdqu	%xmm15, 304(%rsp)
	call	SYM(__darwin_tlv_slow)
	movq	0(%rsp), %rcx
	movq	8(%rsp), %rdx
	movq	16(%rsp), %rsi
	movq	24(%rsp), %r8
	movq	32(%rsp), %r9
	movq	40(%rsp), %r10
	movq	48(%rsp), %r11
	movdqu	64(%rsp), %xmm0
	movdqu	80(%rsp), %xmm1
	movdqu	96(%rsp), %xmm2
	movdqu	112(%rsp), %xmm3
	movdqu	128(%rsp), %xmm4
	movdqu	144(%rsp), %xmm5
	movdqu	160(%rsp), %xmm6
	movdqu	176(%rsp), %xmm7
	movdqu	192(%rsp), %xmm8
	movdqu	208(%rsp), %xmm9
	movdqu	224(%rsp), %xmm10
	movdqu	240(%rsp), %xmm11
	movdqu	256(%rsp), %xmm12
	movdqu	272(%rsp), %xmm13
	movdqu	288(%rsp), %xmm14
	movdqu	304(%rsp), %xmm15
	movq	%rbp, %rsp
	popq	%rbp
	ret
