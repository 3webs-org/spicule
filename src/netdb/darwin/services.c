/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin uses the Linux backend's services.c unchanged: it works from the
 * /etc databases and the resolver's socket calls, with no system call of
 * its own.
 */
#include "../services_posix.inc"
