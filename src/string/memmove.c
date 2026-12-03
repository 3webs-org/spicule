/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include <string.h>
#include <stdint.h>
#include <features.h>
#include "ownership_stubs.h"

__wraps void *memmove(void *dest withtok(writable_span(n)),
	const void *src withtok(readable_span(n)), size_t n) // NOLINT(bugprone-easily-swappable-parameters) -- positional C interface; parameter names distinguish semantic roles
{
	unsigned char *d = dest;
	const unsigned char *s = src;

	if (d == s) return d;
	uintptr_t da = (uintptr_t)d, sa = (uintptr_t)s;
	uintptr_t distance = da < sa ? sa - da : da - sa;
	/* Equal-length spans are disjoint if their starts are at least n apart. */
	if (distance >= n) {
		unsafe_assume_disjoint_span(d, s, n);
		return memcpy(d, s, n);
	}
	if (da < sa) {
		for (size_t i = 0; i < n; i++) d[i] = s[i];
	} else {
		for (size_t i = n; i > 0; i--) d[i - 1] = s[i - 1];
	}
	return dest;
}
