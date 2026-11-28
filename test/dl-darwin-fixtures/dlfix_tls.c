/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Thread-local variables, one initialized and one zero-filled, so a new
 * thread's block must be a copy of the template, not just zeroes.
 */
static __thread int tls_counter;
static __thread long tls_seed = 1000;

int bump_tls_counter(void) { return ++tls_counter; }
long bump_tls_seed(void) { return ++tls_seed; }
