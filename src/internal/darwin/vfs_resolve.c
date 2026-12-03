/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin uses the Linux backend's vfs_resolve.c unchanged: it makes no system
 * call and depends only on POSIX semantics both kernels share.
 */
#include "../vfs_resolve_posix.inc"
