/* C library internals and platform ABI fields intentionally use the
 * implementation-reserved namespace so they cannot collide with users.
 */
// NOLINTBEGIN(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * The process's PT_TLS layout, plus the block builder that turns it into
 * a real per-thread TCB -- promoted out of crt/linux/crt1.c
 * (where the whole thing started as a private, file-scoped routine for
 * the INITIAL thread only) so src/thread/linux/plat_thread.c's
 * __plat_thread_spawn() can give every CLONE_SETTLS'd thread the exact
 * same real, independent TLS block rather than reimplementing (and
 * risking silently diverging from) the same ABI-critical layout a
 * second time. The AArch64 builder lives in tls_setup.c. The
 * x86 variant II builder lives in the Linux CRT.
 *
 * __spicule_linux_tls_layout is written exactly once, by crt1.c's
 * linux_setup_tls() during process startup (before any thread but the
 * initial one exists) -- every later reader, including every
 * pthread_create() call for the rest of the process's life, only reads
 * it. vaddr == 0 means "no PT_TLS segment"; the other three fields are
 * only meaningful when vaddr is nonzero.
 */
#ifndef _SPICULE_LINUX_TLS_H
#define _SPICULE_LINUX_TLS_H

struct spicule_linux_tls_layout {
	unsigned long vaddr;
	unsigned long filesz;
	unsigned long memsz;
	unsigned long align;
};
extern struct spicule_linux_tls_layout __spicule_linux_tls_layout;

/* Build a fresh TCB from the process's initial TLS template. A null
 * result means allocation failed and the caller cannot start a thread. */
void *__spicule_linux_tls_block_create(void);

#if defined(__arm__)
int __spicule_linux_arm_set_tls(void *tp);
#endif

#if defined(__i386__)
struct spicule_linux_tls_descriptor {
	unsigned int entry_number;
	unsigned int base_addr;
	unsigned int limit;
	unsigned int flags;
};

static inline struct spicule_linux_tls_descriptor
__spicule_linux_tls_descriptor(void *tp, unsigned int entry)
{
	/* 32-bit writable data, page-granular limit, usable. */
	struct spicule_linux_tls_descriptor desc = {
		entry, (unsigned int)(unsigned long)tp, 0xfffff, 0x51
	};
	return desc;
}
#endif

#endif

// NOLINTEND(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
