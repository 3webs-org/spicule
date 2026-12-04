/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include "../src/internal/util.h"

int main(void)
{
	size_t result = 0;
	size_t limit = (size_t)-1 / 2;

	/* An oversized initial preference must fall back to the valid request. */
	if (!__util_array_capacity(0, 2, 1, limit + 1, 2, &result) || result != 3)
		return 1;
	if (!__util_array_capacity(4, 4, 1, 4, 2, &result) || result != 8)
		return 2;
	errno = 0;
	if (__util_array_capacity(0, limit, 1, 4, 2, &result) ||
	    errno != ENOMEM || result != 8)
		return 3;
	return 0;
}
