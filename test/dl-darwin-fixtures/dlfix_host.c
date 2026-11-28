/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Imports from the program that loads it (linked -undefined
 * dynamic_lookup, so each is a flat-namespace bind), a pointer to one of
 * them and a pointer to its own data (a bind and a rebase in __DATA), a
 * call into spicule itself (bound through libSystem), and a terminator
 * the loader must run at dlclose(). Built twice, once with dyld-info
 * opcodes and once with chained fixups (test/posix-dl-darwin.c).
 */
#include <string.h>

extern int host_value(void);
extern void host_note_unload(void);

int (*host_fp)(void) = host_value;
static int counter = 40;
int *counter_addr = &counter;

int call_host(void) { return host_fp() + *counter_addr; }
int spicule_strlen(const char *s) { return (int)strlen(s); }

__attribute__((destructor)) static void unloading(void) { host_note_unload(); }
