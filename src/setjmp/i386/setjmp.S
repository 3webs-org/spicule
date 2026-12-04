/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * setjmp for i386 Windows (cdecl).  jmp_buf.__jb holds ebx, esi, edi,
 * ebp, esp, eip in that order; esp is saved as it will be after our ret
 * (argument still in place, return address popped).  sigsetjmp first
 * asks the C helper to save the emulated POSIX signal mask.
 */

#if defined(__leading_underscore) || (defined(_WIN32) && !defined(__TINYC__))
# define _(s) _##s
#else
# define _(s) s
#endif

.text
.globl _(setjmp), _(_setjmp), _(sigsetjmp)
_(sigsetjmp):
	mov	4(%esp),%eax		/* env */
	mov	8(%esp),%ecx		/* savemask */
	push	%ecx
	push	%eax
	call	_(__sigsetjmp_save)
	add	$8,%esp
	jmp	1f
_(setjmp):
_(_setjmp):
1:
	mov	4(%esp),%eax		/* env */
	mov	%ebx,(%eax)
	mov	%esi,4(%eax)
	mov	%edi,8(%eax)
	mov	%ebp,12(%eax)
	lea	4(%esp),%ecx		/* esp after our ret */
	mov	%ecx,16(%eax)
	mov	(%esp),%ecx		/* return address */
	mov	%ecx,20(%eax)
	xor	%eax,%eax
	ret
