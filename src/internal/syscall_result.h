/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef SPICULE_SYSCALL_RESULT_H
#define SPICULE_SYSCALL_RESULT_H

/* Linux raw syscalls report errors as negated errno values in [-4095, -1].
 * The Darwin resolver transport normalizes its failures to the same range. */
static inline int is_sys_error(long ret) __attribute__((pure));
static inline int is_sys_error(long ret)
{
	return (unsigned long)ret >= (unsigned long)-4095L;
}

#endif
