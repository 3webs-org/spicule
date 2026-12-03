/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin uses the Linux backend's sigdelivery.c unchanged: it is written
 * entirely against the platform seam (__plat_semaphore_*,
 * __plat_sigevent_*, __plat_kill_terminate) and makes no system call.
 */
#include "../sigdelivery_posix.inc"
