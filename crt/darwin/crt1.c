/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin program entry. arm64 macOS will not exec a static image, so
 * every program is a dyld-loaded MH_EXECUTE whose LC_MAIN entry point is
 * __darwin_start (programs link with -e ___darwin_start). dyld calls it as
 * an ordinary C function with argc, argv, envp and the "apple" strings,
 * after binding imports and setting up thread-local variables; there is
 * no raw stack or auxv to walk, unlike crt/linux. It never returns: a
 * return would land in dyld, which would call libSystem's exit().
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <string.h>
#include <stdlib.h>
#include "libc.h"
#include "plat_exit.h"
#include "darwin/kern.h"
#include "darwin/tlv.h"

int main(int, char **, char **);
void __darwin_stack_chk_init(void);
void __darwin_sigmask_init(void);

char **environ;
char **__argv;
int __argc;
char *__progname;
char *__progname_full;
char **__darwin_apple;

_Noreturn static void early_die(const char *msg, size_t len) __attribute__((nonnull(1)));
_Noreturn static void early_die(const char *msg, size_t len)
{
	if (__k_write) __k_write(2, msg, len);
	__plat_terminate(111);
}

static char **build_environ(
	char **envp elements_withtok(null_terminated, count), size_t count)
	__attribute__((nonnull(1)));
static char **build_environ(
	char **envp elements_withtok(null_terminated, count), size_t count)
{
	size_t i, evbytes, added;
	char **ev;
	if (!__size_add_checked(count, 1, &added) ||
	    !__size_mul_checked(added, sizeof(char *), &evbytes)) return 0;
	ev = (char **)__malloc(evbytes);
	if (!ev) return 0;
	for (i = 0; i < count; i++) {
		size_t len = strlen(envp[i]);
		size_t bytes;
		char *s;
		if (!__size_add_checked(len, 1, &bytes)) {
			__free(ev);
			return 0;
		}
		s = (char *)__malloc(bytes);
		if (!s) {
			while (i > 0) __free(ev[--i]);
			__free(ev);
			return 0;
		}
		memcpy(s, envp[i], len + 1);
		ev[i] = s;
	}
	ev[count] = 0;
	return ev;
}

_Noreturn void __darwin_start(int argc, char **argv, char **envp, char **apple) // NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp) -- libc-internal name is intentionally reserved against application collision
    __attribute__((nonnull(2, 3)));
_Noreturn void __darwin_start(int argc, char **argv, char **envp, char **apple)
{
	static char empty_progname[] = "";
	size_t envc = 0;
	char *slash;

	if (__darwin_kimport_init() != 0) {
		static const char msg[] = "spicule: cannot locate libsystem_kernel.dylib\n";
		early_die(msg, sizeof msg - 1);
	}
	__darwin_tlv_init();
	__darwin_stack_chk_init();
	if (!__verify_ldbl_layout()) {
		static const char msg[] =
			"spicule: long double bit-layout assumption failed at startup\n";
		early_die(msg, sizeof msg - 1);
	}

	__argc = argc;
	__argv = argv;
	__darwin_apple = apple;
	while (envp[envc]) envc++;
	environ = build_environ(envp, envc);
	if (!environ) {
		static const char msg[] = "spicule: out of memory building environ at startup\n";
		early_die(msg, sizeof msg - 1);
	}
	__progname_full = argc > 0 ? argv[0] : empty_progname;
	slash = __progname_full;
	for (char *p = __progname_full; *p; p++)
		if (*p == '/') slash = p + 1;
	__progname = slash;

	__fd_init();
	__darwin_sigmask_init();
	__signal_init();
	__fenv_init();
	exit(main(argc, argv, environ));
}

// NOLINTEND(misc-include-cleaner)
