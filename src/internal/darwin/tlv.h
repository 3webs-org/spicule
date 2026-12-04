/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Thread-local variable support for the Darwin backend; see
 * src/internal/darwin/tlv.c.
 */
/* C library internals and platform ABI fields intentionally use the
 * implementation-reserved namespace so they cannot collide with users.
 */
// NOLINTBEGIN(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

#ifndef _SPICULE_DARWIN_TLV_H
#define _SPICULE_DARWIN_TLV_H

/* Take over the program's thread-local descriptors from dyld. Called once
 * by crt/darwin/crt1.c on the main thread, after the libsystem_kernel
 * imports are resolved and before anything touches a thread-local. */
int __darwin_tlv_init(void);

/* Startup records this identity for native and emulated TLS lookup. */
extern void **__darwin_tlv_main_tsd;

/* Take over the thread-local descriptors of an image
 * src/dlfcn/darwin/plat_dlfcn.c has mapped and fixed up, `slide` bytes
 * from its link-time addresses. *key is the module number its
 * descriptors now carry, or -1 if it has no thread-locals. 0, or -1 with
 * a message in *why. */
struct dw_mach_header_64;
int __darwin_tlv_register(const struct dw_mach_header_64 *mh, unsigned long slide,
                          long *key, const char **why) __attribute__((nonnull(1, 3, 4)));

/* The image behind module `key` is being unloaded: free the calling
 * thread's block for it. Other threads free theirs when they exit. */
void __darwin_tlv_unregister(long key);

/* The thunk every descriptor spicule owns carries (darwin/<arch>/
 * tlv_thunk.S); its argument is the descriptor. */
void *__darwin_tlv_get_addr(void *desc);

/* Release the calling thread's thread-local blocks. */
void __darwin_tlv_thread_exit(void);

/* Release GNU emulated TLS after destructors and with signals masked. */
void __darwin_emutls_thread_exit(void);

#endif

// NOLINTEND(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
