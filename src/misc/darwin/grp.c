/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin uses the Linux backend's grp.c unchanged: it reads /etc/group,
 * which on macOS lists the groups accounts belong to (staff, admin, ...).
 */
#include "../grp_posix.inc"
