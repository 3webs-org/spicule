/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * getloadavg() for Darwin: sysctl vm.loadavg, a struct loadavg of three
 * fixed-point averages and their scale (<sys/resource.h>), where Linux
 * reads /proc/loadavg.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <stdlib.h>
#include "darwin/kern.h"

struct dw_loadavg {
	unsigned int ldavg[3];
	long fscale;
};

int getloadavg(double *a, int n)
{
	struct dw_loadavg la;
	size_t len = sizeof la;
	int i;
	if (n <= 0) return 0;
	if (__darwin_sysctlbyname("vm.loadavg", &la, &len) < 0 || len < sizeof la || la.fscale <= 0)
		return -1;
	if (n > 3) n = 3;
	for (i = 0; i < n; i++) a[i] = (double)la.ldavg[i] / (double)la.fscale;
	return n;
}

// NOLINTEND(misc-include-cleaner)
