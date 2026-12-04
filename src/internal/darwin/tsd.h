/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin thread-specific data (TSD): the per-thread pointer array the
 * kernel exposes through TPIDRRO_EL0 on arm64 (low three bits carry the
 * CPU number) and %gs on x86_64. A thread spicule creates installs an
 * array of its own (src/thread/darwin/plat_thread.c), and thread-local
 * variables keep their block pointer in one slot of it (darwin/tlv.c).
 *
 * spicule depends on exactly one fixed slot: libsystem_kernel's __error()
 * and its failing-syscall path read the calling thread's errno pointer
 * from DW_TSD_SLOT_ERRNO, the slot number libpthread's <tsd_private.h>
 * shares with libsystem_kernel. Left empty, every thread would share one
 * global errno. The MIG reply-port slot is managed by libsystem_kernel's
 * own mig_*_reply_port() calls, which treat an empty (zero) slot as "none
 * yet", so a zero-filled array is all a new thread needs for it.
 */
/* C library internals and platform ABI fields intentionally use the
 * implementation-reserved namespace so they cannot collide with users.
 */
// NOLINTBEGIN(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

#ifndef _SPICULE_DARWIN_TSD_H
#define _SPICULE_DARWIN_TSD_H

#include <stdint.h>

#define DW_TSD_SLOTS 768
#define DW_TSD_SLOT_ERRNO 1
/* spicule's own: a thread's thread-local block, in arrays spicule owns
 * (never read from the main thread's libpthread-owned TSD). */
#define DW_TSD_SLOT_TLV (DW_TSD_SLOTS - 1)
#define DW_TSD_SLOT_EMUTLS (DW_TSD_SLOTS - 2)
#define DW_TSD_SLOT_POSIX_ERRNO (DW_TSD_SLOTS - 3)

/* Register the initial thread's libpthread-owned TSD before user code. */
void __darwin_errno_init(void);

/* spicule's own: slot 0 of an array spicule installs holds the array's
 * own address, so DW_TSD_SLOT_SELF reads give the base on x86_64, where
 * %gs addresses the array but no instruction yields its address. (On the
 * main thread libpthread keeps its pthread_t there: unique per thread
 * too, but not the array.) */
#define DW_TSD_SLOT_SELF 0

/* A value unique to the calling thread; for a thread spicule created, the
 * address of its TSD array. arm64 reads the array address itself
 * (TPIDRRO_EL0, CPU number in the low three bits), x86_64 reads slot 0. */
#if defined(SPICULE_LINT)
/* Model the unknown value written through the register output operand. */
extern uintptr_t darwin_tsd_register_value(void);
#endif
static inline void **__darwin_tsd_self(void)
{
#if defined(SPICULE_LINT)
	uintptr_t v = darwin_tsd_register_value();
#else
	uintptr_t v;
#endif
#if defined(__aarch64__)
	__asm__ volatile("mrs %0, TPIDRRO_EL0" : "=r"(v));
	v &= ~(uintptr_t)7;
#elif defined(__x86_64__)
	__asm__ volatile("movq %%gs:0, %0" : "=r"(v));
#else
#error "darwin/tsd.h: unsupported architecture"
#endif
	return (void **)v;
}

#endif

// NOLINTEND(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
