/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

/* ARM soft-float EABI preserves r4-r11, sp and the return address. */
typedef unsigned long __jmp_buf[10];
