/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Program startup.
 *
 * The kernel enters a new process's first thread at ntdll's
 * RtlUserThreadStart, which reaches the image's entry point -- this
 * file's _start.  tcc's PE linker names _start as the entry when linking
 * with -nostdlib, so nothing has to be said on the command line.
 *
 * _start declares two parameters, and uses neither.  They are captured
 * into __entry_arg0/__entry_arg1 purely so test/entry-arg.c can report
 * what the OS actually handed the entry point; the PEB itself comes from
 * the TEB.  See __libc_start_main below for why -- a Windows-subsystem
 * image's entry point is not reliably passed anything.
 *
 * What a C program expects to have been done by the time main runs, and
 * is done here: argv split out of the one command line string Windows
 * hands a process, the environment block turned into environ, the three
 * standard handles turned into descriptors 0, 1 and 2, and exit arranged
 * so that main's return value becomes the process's exit status.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <stdlib.h>
#include <wchar.h>
#include "libc.h"
#include "ownership_stubs.h"
#include "plat_exit.h"
#include "rtlib.h"

/* main is always called below with the full three arguments, whichever
 * of the three standard forms the program actually defined. C23 turns
 * the traditional unprototyped `int main();' into an implicit `(void)',
 * which would stop this call from compiling, so the widest prototype is
 * declared instead (mingw-w64 does the same). Passing extra arguments a
 * narrower main ignores is harmless under both ABIs spicule targets:
 * i386 __cdecl (caller pops the stack) and x86_64 Microsoft x64 (caller
 * owns the shadow space) both let a callee read fewer args/registers
 * than were passed for free. C99 5.1.2.2.1 only requires main be
 * callable, not that the declaration match exactly. */
int main(int, char **, char **);

#ifdef __TINYC__
/* The PE linker supplies these bounds even when the array is empty.
 * On i386, the C names lose one underscore to ABI symbol decoration. */
#ifdef __leading_underscore
#define __init_array_start _init_array_start
#define __init_array_end _init_array_end
#endif
typedef void (*init_fn)(int, char **, char **);
extern init_fn __init_array_start[];
extern init_fn __init_array_end[];

static void run_constructors(void)
{
	for (init_fn *fn = __init_array_start; fn != __init_array_end; fn++)
		(*fn)(__argc, __argv, __environ);
}
#endif

PPEB __peb;
char **environ;
char **__argv;
int __argc;
char *__progname;
char *__progname_full;

/* Splits a Windows command line by the CommandLineToArgvW rules:
 * arguments separated by unquoted spaces/tabs; a quote toggles
 * "in quotes"; 2n backslashes + quote = n backslashes + special quote,
 * 2n+1 = n backslashes + literal quote; "" inside quotes is a literal
 * quote (post-2008 rule). The first argument (program name) is special:
 * backslashes are never escapes, only quotes delimit it. */
/* p is nonnull per NT's own UNICODE_STRING invariant (Buffer is
 * non-NULL whenever Length > 0), not derivable from the `i < n` guards
 * alone. */
static int split_cmdline(const WCHAR *p, size_t n,
                         char ***argvp withtok(internal_heap_allocated) out_only)
    __attribute__((nonnull(1, 3)));
static int split_cmdline(const WCHAR *p, size_t n,
                         char ***argvp withtok(internal_heap_allocated) out_only)
{
	WCHAR *buf;
	char **argv elements_withtok(internal_heap_allocated, argc);
	int argc = 0;
	size_t i = 0, cap = 2, units, bytes;

	if (!__size_add_checked(n, 1, &units) ||
	    !__size_mul_checked(units, sizeof(WCHAR), &bytes)) return -1;
	buf = __malloc(bytes);
	if (!buf) return -1;
	argv = (char **)__malloc(sizeof(char *[2]));
	if (!argv) goto fail;

	/* program name */
	{
		size_t o = 0;
		int inq = 0;
		while (i < n && (p[i] == ' ' || p[i] == '\t')) i++;
		while (i < n) {
			if (p[i] == '"') { inq = !inq; i++; continue; }
			if (!inq && (p[i] == ' ' || p[i] == '\t')) break;
			buf[o++] = p[i++];
		}
		argv[argc] = __utf16_to_utf8(buf, o);
		if (!argv[argc]) goto fail;
		argc++;
	}

	for (;;) {
		size_t o = 0;
		int inq = 0;
		while (i < n && (p[i] == ' ' || p[i] == '\t')) i++;
		if (i >= n) break;
		for (;;) {
			if (i >= n) break;
			if (p[i] == '\\') {
				size_t nb = 0;
				while (i < n && p[i] == '\\') { nb++; i++; }
				if (i < n && p[i] == '"') {
					size_t k;
					for (k = 0; k < nb / 2; k++) buf[o++] = '\\';
					if (nb & 1) { buf[o++] = '"'; i++; }
					/* even: the quote is handled by the loop */
				} else {
					size_t k;
					for (k = 0; k < nb; k++) buf[o++] = '\\';
				}
				continue;
			}
			if (p[i] == '"') {
				if (inq && i + 1 < n && p[i+1] == '"') { buf[o++] = '"'; i += 2; continue; }
				inq = !inq; i++;
				continue;
			}
			if (!inq && (p[i] == ' ' || p[i] == '\t')) break;
			buf[o++] = p[i++];
		}
		if ((size_t)argc + 1 >= cap) {
			size_t next;
			char **nv;
			if (!__array_next_capacity(cap, (size_t)argc, 2, 2,
			    sizeof *argv, &next) ||
			    !__size_mul_checked(next, sizeof *argv, &bytes)) goto fail;
			nv = (char **)__malloc(bytes);
			if (!nv) goto fail;
			for (int j = 0; j < argc; j++) nv[j] = argv[j];
			__free((void *)argv);
			argv = nv;
			cap = next;
		}
		argv[argc] = __utf16_to_utf8(buf, o);
		if (!argv[argc]) goto fail;
		argc++;
	}
	argv[argc] = 0;
	__free(buf);
	*argvp = argv;
	return argc;

fail:
	while (argc > 0) __free(argv[--argc]);
	__free((void *)argv);
	__free(buf);
	return -1;
}

static size_t environment_entry_length(
	const unsigned char *s withtok(readable_span(cap)), size_t cap)
{
	return wcsnlen((const WCHAR *)s, cap / sizeof(WCHAR));
}

/* The environment block is a sequence of NUL-terminated UTF-16 strings
 * ended by an empty one.  Windows keeps some "=C:=C:\dir" entries for
 * per-drive current directories; those are kept too, the way msvcrt and
 * Cygwin keep them, since a child may need them. */
withtok(internal_heap_allocated)
static char **build_environ(
	const unsigned char *env withtok(readable_span(cap)), size_t cap)
    SPICULE_REQUIRES(__spicule_peb_lock_token);
withtok(internal_heap_allocated)
static char **build_environ(
	const unsigned char *env withtok(readable_span(cap)), size_t cap)
{
	size_t count = 0, i, slots, bytes;
	size_t pos = 0, len;
	char **ev elements_withtok(internal_heap_allocated, i);

	if (!env) {
		ev = (char **)__malloc(sizeof(char *));
		if (ev) ev[0] = 0;
		return ev;
	}
	while (pos < cap) {
		len = environment_entry_length(env + pos, cap - pos);
		if (len >= (cap - pos) / sizeof(WCHAR))
			__plat_terminate(STATUS_INVALID_IMAGE_FORMAT);
		if (!len) break;
		pos += (len + 1) * sizeof(WCHAR);
		count++;
	}
	if (pos == cap)
		__plat_terminate(STATUS_INVALID_IMAGE_FORMAT);
	if (!__size_add_checked(count, 1, &slots) ||
	    !__size_mul_checked(slots, sizeof *ev, &bytes)) return 0;
	ev = (char **)__malloc(bytes);
	if (!ev) return 0;
	for (pos = 0, i = 0; i < count; i++) {
		const WCHAR *entry;
		if (pos >= cap) __plat_terminate(STATUS_INVALID_IMAGE_FORMAT);
		len = environment_entry_length(env + pos, cap - pos);
		if (!len || len >= (cap - pos) / sizeof(WCHAR))
			__plat_terminate(STATUS_INVALID_IMAGE_FORMAT);
		entry = (const WCHAR *)(env + pos);
		if (!entry) __plat_terminate(STATUS_INVALID_IMAGE_FORMAT);
		ev[i] = __utf16_to_utf8(entry, len);
		if (!ev[i]) {
			while (i > 0) __free(ev[--i]);
			__free((void *)ev);
			return 0;
		}
		pos += (len + 1) * sizeof(WCHAR);
	}
	ev[i] = 0;
	return ev;
}

/* Older process-parameter layouts end before EnvironmentSize.
 * The loader supplies a terminated block in readable memory. Bound the
 * scan by the contiguous region reported at startup. The region can
 * also contain other allocations. */
static size_t environment_capacity(const WCHAR *env)
    SPICULE_REQUIRES(__spicule_peb_lock_token);
static size_t environment_capacity(const WCHAR *env)
{
	MEMORY_BASIC_INFORMATION mbi = {0};
	uintptr_t base, address, offset;

	if (!env) return 0;
	if (!NT_SUCCESS(NtQueryVirtualMemory(NtCurrentProcess(), (void *)env,
	    MemoryBasicInformation, &mbi, sizeof mbi, 0)) ||
	    mbi.State != MEM_COMMIT)
		__plat_terminate(STATUS_INVALID_IMAGE_FORMAT);
	switch (mbi.Protect) {
	case PAGE_READONLY:
	case PAGE_READWRITE:
	case PAGE_EXECUTE_READ:
	case PAGE_EXECUTE_READWRITE:
	case PAGE_WRITECOPY:
	case PAGE_EXECUTE_WRITECOPY:
		break;
	default:
		__plat_terminate(STATUS_INVALID_IMAGE_FORMAT);
	}
	address = (uintptr_t)env;
	base = (uintptr_t)mbi.BaseAddress;
	if (address < base || address % sizeof *env)
		__plat_terminate(STATUS_INVALID_IMAGE_FORMAT);
	offset = address - base;
	if (offset >= mbi.RegionSize)
		__plat_terminate(STATUS_INVALID_IMAGE_FORMAT);
	return mbi.RegionSize - offset;
}

void __libc_start_main(void)
{
	static const WCHAR empty[] = { 0 };
	PRTL_USER_PROCESS_PARAMETERS pp;
	const WCHAR *command, *image, *environment;
	size_t environment_bytes;
	char **argv = 0;
	int rc;

	/* The PEB comes out of the TEB, not out of an entry-point argument:
	 * whether that argument even holds the PEB depends on NT's era.
	 * NT 4.0 through Server 2003 call a Subsystem-3 entry point with
	 * NO arguments at all (PPROCESS_START_ROUTINE is DWORD(WINAPI
	 * *)(VOID)); the PEB sits in EBX from the initial thread context
	 * but is never pushed for the callee, so reading "the first
	 * argument" there gets a stale stack slot instead (in practice the
	 * pseudo-handle 0xFFFFFFFE, which faults at address 0xE if
	 * dereferenced as a PEB). Vista and later start threads at
	 * ntdll!RtlUserThreadStart, whose thread parameter genuinely is
	 * the PEB. No Microsoft documentation specifies which, and there
	 * is no reliable runtime test to distinguish a stale slot from a
	 * real PEB pointer -- so the TEB, which every thread has before
	 * any user code runs on any NT version, is read instead.
	 *
	 * __teb() (src/internal/{i386,x86_64}/teb.c) is a two-instruction
	 * read of fs:0x18 / gs:0x30, not an ntdll import -- unlike
	 * RtlGetCurrentPeb(), which under -Wl,--delay-all would be a
	 * delay-load stub whose first resolution needs __peb already set,
	 * a chicken-and-egg deadlock.
	 *
	 * TEB.ProcessEnvironmentBlock is at +0x30 on i386 and +0x60 on
	 * x86_64; nt.h asserts this against ReactOS's own layout tests. */
	__peb = __teb()->ProcessEnvironmentBlock;
	if (!__peb || !(pp = __peb->ProcessParameters))
		__plat_terminate(STATUS_INVALID_IMAGE_FORMAT);

	/* Checked as early as possible while still able to report why: a
	 * diagnostic needs pp->StandardError, unavailable before the two
	 * lines above. Nothing before this touches a long double, and
	 * __fenv_init() below would be the first thing that does. Writes
	 * directly via NtWriteFile, not stdio, since stdio isn't
	 * initialized yet; STATUS_INVALID_IMAGE_FORMAT is NT's status for
	 * an ABI mismatch, the same category of failure as this one. */
	if (!__verify_ldbl_layout()) {
		static const char msg[] =
			"spicule: long double bit-layout assumption failed at startup\r\n";
		IO_STATUS_BLOCK io;
		if (pp->StandardError)
			NtWriteFile(pp->StandardError, 0, 0, 0, &io, msg,
				sizeof msg - 1, 0, 0);
		__plat_terminate(STATUS_INVALID_IMAGE_FORMAT);
	}

	command = pp->CommandLine.Buffer;
	image = pp->ImagePathName.Buffer;
	if ((!command && pp->CommandLine.Length) || (!image && pp->ImagePathName.Length))
		__plat_terminate(STATUS_INVALID_IMAGE_FORMAT);
	__argc = split_cmdline(command ? command : empty, pp->CommandLine.Length / sizeof(WCHAR), &argv);
	if (__argc < 0 || !argv) __plat_terminate(STATUS_NO_MEMORY);
	__argv = argv;
	__progname = argv[0];
	__progname_full = __utf16_to_utf8(image ? image : empty, pp->ImagePathName.Length / sizeof(WCHAR));
	if (!__progname_full) __plat_terminate(STATUS_NO_MEMORY);
	/* NT environment setters hold the PEB lock. Use the real NT pair
	 * before pthread initialization so the borrowed block cannot move
	 * during the query and copy. */
	(RtlAcquirePebLock)();
	environment = pp->Environment;
	environment_bytes = environment_capacity(environment);
	/* The startup region query establishes this borrowed input extent. */
	unsafe_assume_readable_span(environment, environment_bytes);
	__environ = build_environ((const unsigned char *)environment, environment_bytes);
	(RtlReleasePebLock)();
	if (!__environ) __plat_terminate(STATUS_NO_MEMORY);

	__fd_init();
	__signal_init();
#ifdef _WIN32
	if (__itimer_exec_startup() < 0) __plat_terminate(STATUS_UNSUCCESSFUL);
#endif
	__fenv_init();

#ifdef __TINYC__
	run_constructors();
#endif
	rc = main(__argc, __argv, __environ);
	exit(rc);
}

/* Exists to be *measured* by test/entry-arg.c, not used: __libc_start_main
 * never reads it, taking the PEB from the TEB instead (see above). Must
 * never become the source of __peb -- it's the quantity under
 * measurement. */
void *__entry_arg0;

/* Captured alongside __entry_arg0 as a control: nobody claims the entry
 * point takes two arguments, so this confirms the capture reads real
 * incoming machine state rather than a hardcoded answer. */
void *__entry_arg1;

/* Named arg0/arg1, not peb: whether either slot holds a PEB is exactly
 * what is under measurement, not known in advance. */
void _start(void *arg0, void *arg1)
{
	__entry_arg0 = arg0;
	__entry_arg1 = arg1;
	__libc_start_main();
}

// NOLINTEND(misc-include-cleaner)
