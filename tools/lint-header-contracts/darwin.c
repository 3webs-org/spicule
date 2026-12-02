/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

/* Header helpers' own contracts, checked against their bodies: see
 * util.c in this directory. The macOS backend's headers only build for a
 * macOS target, so on any other target this translation unit is empty. */
#ifdef __APPLE__
#include "darwin/kern.h"
#include "darwin/macho.h"
#include "darwin/tsd.h"
#endif
