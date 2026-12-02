/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * The Darwin backend's wait/wake object: the same {word, max, kind}
 * shape src/internal/linux/sync.h documents (a semaphore's count or an
 * event's flag, its ceiling, and which of the two it is), waited on with
 * __ulock_wait2()/__ulock_wake() where Linux uses futex(2). File-backed
 * objects use shared operations. Private mappings need a process-local
 * key that stays stable through fork and copy-on-write.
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
	unsigned char shared;
};

/* The shared flag occupies padding in the existing file-backed layout. */
_Static_assert(sizeof(struct spicule_darwin_sync) == 12, "Darwin sync file layout");

#endif

// NOLINTEND(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
