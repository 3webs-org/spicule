/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * A weak import nothing defines: the loader must bind it to NULL rather
 * than fail the load.
 */
extern int nobody_defines_this(void) __attribute__((weak_import));
int weak_is_null(void) { return nobody_defines_this == 0; }
