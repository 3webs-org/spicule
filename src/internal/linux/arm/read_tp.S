/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

.syntax unified
.arm
.text
.globl __aeabi_read_tp
.type __aeabi_read_tp, %function
/* ARMv5 has no TLS register readable in user mode. The Linux helper
 * returns TP in r0 and preserves r1-r3 as required by the EABI. */
__aeabi_read_tp:
	ldr ip, =0xffff0fe0
	bx ip
.size __aeabi_read_tp, .-__aeabi_read_tp
.section .note.GNU-stack,"",%progbits
