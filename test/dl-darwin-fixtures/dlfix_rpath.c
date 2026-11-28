/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Linked against dlfix_dep_rpath.dylib, whose install name is
 * @rpath/dlfix_dep_rpath.dylib, with an LC_RPATH of @loader_path: the
 * loader must search the run path to find it.
 */
extern int dep_answer(void);
int rpath_answer(void) { return dep_answer() + 2000; }
