/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * The Darwin backend's wait/wake object: the same {word, max, kind}
 * shape src/internal/linux/sync.h documents (a semaphore's count or an
 * event's flag, its ceiling, and which of the two it is), waited on with
 * __ulock_wait2()/__ulock_wake() where Linux uses futex(2). The shared
 * ("compare and wait shared") operations are used throughout because
 * named semaphores, mutants and stop events live in MAP_SHARED files and
 * are waited on from several processes; they work for private memory as
 * well.
 */
/* C library internals and platform ABI fields intentionally use the
 * implementation-reserved namespace so they cannot collide with users.
 */
// NOLINTBEGIN(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

#ifndef _SPICULE_DARWIN_SYNC_H
#define _SPICULE_DARWIN_SYNC_H

enum { SPICULE_DW_SYNC_SEMAPHORE = 1, SPICULE_DW_SYNC_EVENT = 2,
       SPICULE_DW_SYNC_INITIALIZING = 3 };

struct spicule_darwin_sync {
	int word;
	int max;
	unsigned char kind;
};

/* Block while *word == expected, for at most timeout_ns (negative: no
 * limit). Returns 0 on a wake or a changed word, -ETIMEDOUT, -EINTR or
 * another negative errno (spicule numbering). */
int __darwin_word_wait(int *word, int expected, long long timeout_ns)
	__attribute__((nonnull(1)));
void __darwin_word_wake(int *word, int all) __attribute__((nonnull(1)));

#endif

// NOLINTEND(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
