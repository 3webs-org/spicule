/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin uses the Linux backend's plat_ualarm.c unchanged: ualarm() over
 * setitimer(), with no system call of its own.
 */
#include "../plat_ualarm_posix.inc"
