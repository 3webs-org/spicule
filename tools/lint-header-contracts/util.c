/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

/* The analyzer treats only a translation unit's own functions as top
 * frames, never static inline functions defined in a header. Contracts
 * those helpers declare (capacity_on_success on __util_array_capacity, the
 * token contracts on the allocation wrappers) are therefore checked
 * against their bodies only here, where tools/lint.sh's ownership stage
 * analyzes this file with header functions included. */
#include "util.h"
