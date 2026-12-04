/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Linked with the production start.o and invoked with one argument.
 * Observe the ABI before any C prologue can change the stack.
 */

__asm__(
	".text\n"
	".globl __linux_start_main\n"
	"__linux_start_main:\n"
#if defined(__aarch64__)
	"mov x9, sp\n"
	"tst x9, #15\n"
	"b.ne 1f\n"
	"ldr x9, [x0]\n"
	"cmp x9, #2\n"
	"b.ne 1f\n"
	"mov x0, #0\n"
	"b 2f\n"
	"1: mov x0, #1\n"
	"2: mov x8, #94\n"
	"svc #0\n"
#elif defined(__x86_64__)
	"lea 8(%rsp), %rax\n"
	"test $15, %rax\n"
	"jne 1f\n"
	"test %rbp, %rbp\n"
	"jne 1f\n"
	"cmpq $2, (%rdi)\n"
	"jne 1f\n"
	"xor %edi, %edi\n"
	"jmp 2f\n"
	"1: mov $1, %edi\n"
	"2: mov $231, %eax\n"
	"syscall\n"
#elif defined(__i386__)
	"lea 4(%esp), %ecx\n"
	"test $15, %ecx\n"
	"jne 1f\n"
	"test %ebp, %ebp\n"
	"jne 1f\n"
	"mov 4(%esp), %ecx\n"
	"cmpl $2, (%ecx)\n"
	"jne 1f\n"
	"xor %ebx, %ebx\n"
	"jmp 2f\n"
	"1: mov $1, %ebx\n"
	"2: mov $1, %eax\n"
	"int $0x80\n"
#else
#error unsupported Linux startup ABI
#endif
);
