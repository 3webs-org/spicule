/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin implementation of src/internal/plat_exit.h: libsystem_kernel's
 * _exit(), the raw exit syscall wrapper, with no atexit or libSystem
 * teardown behind it.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include "plat_exit.h"
#include "darwin/kern.h"

_Noreturn void __plat_terminate(int code)
{
	if (__k_exit) __k_exit(code);
	for (;;) __builtin_trap();
}

// NOLINTEND(misc-include-cleaner)
