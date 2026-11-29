/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Stack-protector support for Darwin. Apple's clang enables
 * -fstack-protector by default, so ordinary programs built against
 * spicule reference these two symbols; on this platform they would
 * otherwise have to come from libSystem, which lib/libSystem.tbd does not
 * export. The guard is filled from getentropy() by crt/darwin/crt1.c
 * before main(); the library itself is built with -fno-stack-protector,
 * so nothing checks it before then.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <signal.h>
#include "plat_signal.h"
#include "darwin/kern.h"
#include "darwin/abi.h"

unsigned long __stack_chk_guard = 0x5350494355ul;

void __darwin_stack_chk_init(void)
{
	unsigned long g = 0;
	if (__k_getentropy(&g, sizeof g) == 0 && g) __stack_chk_guard = g;
}

_Noreturn void __stack_chk_fail(void)
{
	static const char msg[] = "spicule: stack smashing detected\n";
	__k_write(2, msg, sizeof msg - 1);
	__plat_sig_default_terminate(SIGABRT);
	for (;;) __k_exit(128 + DW_SIGABRT);
}

// NOLINTEND(misc-include-cleaner)
