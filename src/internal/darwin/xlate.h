/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Translation between spicule's public numbering (Linux's) and Darwin's
 * for the values every Darwin backend passes through: signals, siginfo,
 * open(2) flags, *at() flags and directory descriptors. See
 * src/internal/darwin/xlate.c.
 */
/* C library internals and platform ABI fields intentionally use the
 * implementation-reserved namespace so they cannot collide with users.
 */
// NOLINTBEGIN(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

#ifndef _SPICULE_DARWIN_XLATE_H
#define _SPICULE_DARWIN_XLATE_H

#include <signal.h>
#include "darwin/abi.h"

/* 0 when the other side has no such signal (spicule's realtime signals,
 * SIGSTKFLT and SIGPWR; Darwin's SIGEMT and SIGINFO). */
int __darwin_sig_to(int sig);
int __darwin_sig_from(int dwsig);

/* Darwin's 32-bit sigset_t from spicule's, and back; signals with no
 * counterpart are dropped. */
unsigned __darwin_sigset_to(const sigset_t *set) __attribute__((nonnull(1)));
void __darwin_sigset_from(unsigned dwset, sigset_t *out) __attribute__((nonnull(2)));

void __darwin_siginfo_from(const struct dw_siginfo *in, siginfo_t *out)
	__attribute__((nonnull(1, 2)));

int __darwin_open_flags(int flags);
unsigned __darwin_open_flags_from(int dwflags);
int __darwin_at_flags(int flags);

/* The kernel descriptor behind a spicule dirfd argument for `path`: an
 * absolute path ignores dirfd, as every *at() function specifies, and
 * AT_FDCWD maps to Darwin's AT_FDCWD; anything else must be an open
 * descriptor, else -1 with errno = EBADF. */
int __darwin_dirfd(int dirfd, const char *path);

#endif

// NOLINTEND(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
