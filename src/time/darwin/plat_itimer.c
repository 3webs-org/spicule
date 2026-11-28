/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin uses the Linux backend's plat_itimer.c unchanged: setitimer() and
 * getitimer() over POSIX timer_create(), with no system call of their own.
 */
#include "../linux/plat_itimer.c"
