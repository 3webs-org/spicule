/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef SPICULE_IPC_NAME_H
#define SPICULE_IPC_NAME_H

#include <stdlib.h>

static inline const char *ipc_tmpdir(void)
{
	const char *dir = getenv("TMPDIR");
	if (!dir || !*dir) dir = getenv("TMP");
	if (!dir || !*dir) dir = getenv("TEMP");
	return dir && *dir ? dir : ".";
}

static inline int ipc_name_char(unsigned char c) __attribute__((pure));
static inline int ipc_name_char(unsigned char c)
{
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
	       (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
}

#endif
