/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef SPICULE_LINUX_VDSO_H
#define SPICULE_LINUX_VDSO_H

/* Called by the Linux CRT after TLS is installed and before main. */
void linux_vdso_init(const long *auxv) __attribute__((nonnull(1)));

#endif
