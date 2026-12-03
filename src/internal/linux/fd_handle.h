/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef SPICULE_LINUX_FD_HANDLE_H
#define SPICULE_LINUX_FD_HANDLE_H

#include "plat_handle.h"

/* Linux file handles store fd + 1 so that zero remains the null handle. */
static inline int linux_unbox_fd(__plat_handle_t h) __attribute__((pure));
static inline int linux_unbox_fd(__plat_handle_t h)
{
	return (int)((long)h - 1);
}

#endif
