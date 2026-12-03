/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE // NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp) -- GNU feature-test macro has its specified reserved spelling
#include <strings.h>
#include <string.h>

void bzero(void *s withtok(writable_span(n)), size_t n)
{
	memset(s, 0, n);
}

#ifdef __APPLE__
/* Clang can lower aggregate zero initialization to this Darwin ABI
 * symbol even in a freestanding build. */
void darwin_bzero(void *s withtok(writable_span(n)), size_t n) __asm__("___bzero");
void darwin_bzero(void *s withtok(writable_span(n)), size_t n)
{
	memset(s, 0, n);
}
#endif
