/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * ioctl(): a deliberately small, honest set of requests, not a general
 * escape hatch. Exactly three are recognised:
 *
 *   - FIONREAD: for __FD_PIPE, NtQueryInformationFile's ReadDataAvailable
 *     (the same field src/select/select.c's __fd_probe() queries, as a
 *     count instead of a boolean); for __FD_FILE, EndOfFile minus the
 *     current position. Anything else gets EINVAL, not a fabricated 0.
 *   - TIOCGWINSZ: on NT, ConsolepGetScreenBufferInfo through the console
 *     driver (src/internal/condrv.h), falling back to kernel32's
 *     GetConsoleScreenBufferInfo() where that is built in; ENOTTY when
 *     neither answers or on a non-console fd. On Linux it's a real ioctl(2)
 *     (src/ioctl/linux/plat_ioctl.c), with no fd-type pre-check since
 *     the kernel's own dispatch already answers ENOTTY for a non-tty.
 *   - FIONBIO: toggles O_NONBLOCK, the same flag fcntl(F_SETFL) flips.
 *     Pipes already return EAGAIN unconditionally on an empty read
 *     (src/unistd/read.c), so this stores the bit but enables no new
 *     blocking behavior.
 *
 * Every other request fails EINVAL — there is no silent no-op fallback
 * for an unknown request.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <sys/ioctl.h>
#include <fcntl.h>
#include <stdarg.h>
#include <string.h>
#include <errno.h>
#include "libc.h"
#include "plat_ioctl.h"
#if !defined(__linux__) && !defined(__APPLE__)
#include "condrv.h"
#endif
#ifdef SPICULE_USE_KERNEL32
#include "kernel32.h"
#endif

static int fionread_pipe(struct __fd *f, int *out)
    __attribute__((nonnull(1, 2)));
static int fionread_pipe(struct __fd *f, int *out)
{
	return __plat_fionread_pipe(f->h, out);
}

#if !defined(__linux__) && !defined(__APPLE__)
/* TIOCGWINSZ, ntdll first: ConsolepGetScreenBufferInfo through the
 * console driver (src/internal/condrv.h), with kernel32's
 * GetConsoleScreenBufferInfo() only as the SPICULE_USE_KERNEL32 fallback
 * for a host that does not speak that protocol. Both answer -1 without
 * setting errno; the caller decides that "no console answered" is
 * ENOTTY. */
static int winsize_condrv(HANDLE h, struct winsize *ws)
    __attribute__((nonnull(2)));
static int winsize_condrv(HANDLE h, struct winsize *ws)
{
	CONSOLE_SCREENBUFFERINFO_MSG info;

	memset(&info, 0, sizeof info);
	if (__condrv_call(h, ConsolepGetScreenBufferInfo, &info, sizeof info) < 0) return -1;
	ws->ws_col = (unsigned short)info.CurrentWindowSizeX;
	ws->ws_row = (unsigned short)info.CurrentWindowSizeY;
	ws->ws_xpixel = 0;
	ws->ws_ypixel = 0;
	return 0;
}

static int winsize_kernel32(HANDLE h, struct winsize *ws)
    __attribute__((nonnull(2)));
static int winsize_kernel32(HANDLE h, struct winsize *ws)
{
#ifdef SPICULE_USE_KERNEL32
	PVOID dll, proc;
	UNICODE_STRING dllname;
	ANSI_STRING procname;
	CONSOLE_SCREEN_BUFFER_INFO info;

	RtlInitUnicodeString(&dllname, L"kernel32.dll");
	if (!NT_SUCCESS(LdrLoadDll(0, 0, &dllname, &dll))) return -1;
	procname.Buffer = "GetConsoleScreenBufferInfo";
	procname.Length = procname.MaximumLength =
		sizeof "GetConsoleScreenBufferInfo" - 1;
	if (!NT_SUCCESS(LdrGetProcedureAddress(dll, &procname, 0, &proc))) return -1;
	if (!((BOOL (NTAPI *)(HANDLE, CONSOLE_SCREEN_BUFFER_INFO *))proc)(h, &info)) return -1;
	ws->ws_col = (unsigned short)(info.srWindow.Right - info.srWindow.Left + 1);
	ws->ws_row = (unsigned short)(info.srWindow.Bottom - info.srWindow.Top + 1);
	ws->ws_xpixel = 0;
	ws->ws_ypixel = 0;
	return 0;
#else
	(void)h;
	(void)ws;
	return -1;
#endif
}
#endif

static int fionread_file(struct __fd *f, int *out)
    __attribute__((nonnull(1, 2)));
static int fionread_file(struct __fd *f, int *out)
{
	long long eof, pos;
	if (__plat_file_eof_and_pos(f->h, &eof, &pos) < 0) return -1;
	if (!__file_remaining_count(eof, pos, out)) {
		errno = EOVERFLOW;
		return -1;
	}
	return 0;
}

int ioctl(int fd, unsigned long req, ...) // NOLINT(bugprone-easily-swappable-parameters) -- positional C interface; parameter names distinguish semantic roles
{
	struct __fd *f = __fd_get(fd);

	if (!f) return -1;

	switch (req) {
	case FIONREAD: {
		va_list ap;
		int *arg;
		int n = 0;
		va_start(ap, req);
		arg = va_arg(ap, int *);
		va_end(ap);
		if (!arg) { errno = EFAULT; return -1; }
		if (f->type == __FD_PIPE) { if (fionread_pipe(f, &n) < 0) return -1; }
		else if (f->type == __FD_FILE) { if (fionread_file(f, &n) < 0) return -1; }
		else { errno = EINVAL; return -1; }
		*arg = n;
		return 0;
	}
	case TIOCGWINSZ: {
		va_list ap;
		struct winsize *arg;
		va_start(ap, req);
		arg = va_arg(ap, struct winsize *);
		va_end(ap);
		if (!arg) { errno = EFAULT; return -1; }
#if defined(__linux__) || defined(__APPLE__)
		return __plat_tiocgwinsz(f->h, arg);
#else
		if (f->type != __FD_CONSOLE) { errno = ENOTTY; return -1; }
		if (winsize_condrv(f->h, arg) == 0) return 0;
		if (winsize_kernel32(f->h, arg) == 0) return 0;
		errno = ENOTTY;
		return -1;
#endif
	}
	case FIONBIO: {
		va_list ap;
		const int *arg;
		va_start(ap, req);
		arg = va_arg(ap, int *);
		va_end(ap);
		if (!arg) { errno = EFAULT; return -1; }
		f->flags = *arg ? (f->flags | O_NONBLOCK) : (f->flags & ~(unsigned)O_NONBLOCK);
		return 0;
	}
	default:
		errno = EINVAL;
		return -1;
	}
}

// NOLINTEND(misc-include-cleaner)
