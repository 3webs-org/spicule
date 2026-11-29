/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin <-> spicule value translation (see darwin/xlate.h). spicule's
 * numbering is Linux's; Darwin's is BSD's. Values below are from the
 * macOS SDK's <sys/signal.h> and <sys/fcntl.h> and spicule's own
 * include/signal.h and include/fcntl.h.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <fcntl.h>
#include <string.h>
#include "libc.h"
#include "darwin/kern.h"
#include "darwin/xlate.h"

/* Indexed by spicule signal number, 1..31. */
static const unsigned char sig_to_darwin[32] = {
	[SIGHUP] = DW_SIGHUP, [SIGINT] = DW_SIGINT, [SIGQUIT] = DW_SIGQUIT,
	[SIGILL] = DW_SIGILL, [SIGTRAP] = DW_SIGTRAP, [SIGABRT] = DW_SIGABRT,
	[SIGBUS] = DW_SIGBUS, [SIGFPE] = DW_SIGFPE, [SIGKILL] = DW_SIGKILL,
	[SIGUSR1] = DW_SIGUSR1, [SIGSEGV] = DW_SIGSEGV, [SIGUSR2] = DW_SIGUSR2,
	[SIGPIPE] = DW_SIGPIPE, [SIGALRM] = DW_SIGALRM, [SIGTERM] = DW_SIGTERM,
	[SIGCHLD] = DW_SIGCHLD, [SIGCONT] = DW_SIGCONT, [SIGSTOP] = DW_SIGSTOP,
	[SIGTSTP] = DW_SIGTSTP, [SIGTTIN] = DW_SIGTTIN, [SIGTTOU] = DW_SIGTTOU,
	[SIGURG] = DW_SIGURG, [SIGXCPU] = DW_SIGXCPU, [SIGXFSZ] = DW_SIGXFSZ,
	[SIGVTALRM] = DW_SIGVTALRM, [SIGPROF] = DW_SIGPROF, [SIGWINCH] = DW_SIGWINCH,
	[SIGIO] = DW_SIGIO, [SIGSYS] = DW_SIGSYS,
};

int __darwin_sig_to(int sig)
{
	if (sig > 0 && sig < (int)sizeof sig_to_darwin) return sig_to_darwin[sig];
	return 0;
}

int __darwin_sig_from(int dwsig)
{
	int s;
	if (dwsig <= 0 || dwsig >= DW_NSIG) return 0;
	for (s = 1; s < (int)sizeof sig_to_darwin; s++)
		if (sig_to_darwin[s] == dwsig) return s;
	return 0;
}

unsigned __darwin_sigset_to(const sigset_t *set)
{
	unsigned out = 0;
	int s;
	for (s = 1; s < (int)sizeof sig_to_darwin; s++) {
		int d = sig_to_darwin[s];
		if (d && sigismember(set, s) == 1) out |= 1u << (d - 1);
	}
	return out;
}

void __darwin_sigset_from(unsigned dwset, sigset_t *out)
{
	int d;
	sigemptyset(out);
	for (d = 1; d < DW_NSIG; d++) {
		int s;
		if (!(dwset & (1u << (d - 1)))) continue;
		s = __darwin_sig_from(d);
		if (s) sigaddset(out, s);
	}
}

static int si_code_from(int sig, int code)
{
	switch (code) {
	case DW_SI_USER: return SI_USER;
	case DW_SI_QUEUE: return SI_QUEUE;
	case DW_SI_TIMER: return SI_TIMER;
	case DW_SI_ASYNCIO: return SI_ASYNCIO;
	case DW_SI_MESGQ: return SI_MESGQ;
	default: break;
	}
	if (sig == SIGILL) {
		switch (code) {
		case DW_ILL_ILLOPC: return ILL_ILLOPC;
		case DW_ILL_ILLTRP: return ILL_ILLTRP;
		case DW_ILL_PRVOPC: return ILL_PRVOPC;
		case DW_ILL_ILLOPN: return ILL_ILLOPN;
		case DW_ILL_ILLADR: return ILL_ILLADR;
		case DW_ILL_PRVREG: return ILL_PRVREG;
		case DW_ILL_COPROC: return ILL_COPROC;
		case DW_ILL_BADSTK: return ILL_BADSTK;
		default: return ILL_ILLOPC;
		}
	}
	if (sig == SIGFPE) {
		switch (code) {
		case DW_FPE_FLTDIV: return FPE_FLTDIV;
		case DW_FPE_FLTOVF: return FPE_FLTOVF;
		case DW_FPE_FLTUND: return FPE_FLTUND;
		case DW_FPE_FLTRES: return FPE_FLTRES;
		case DW_FPE_FLTINV: return FPE_FLTINV;
		case DW_FPE_FLTSUB: return FPE_FLTSUB;
		case DW_FPE_INTDIV: return FPE_INTDIV;
		case DW_FPE_INTOVF: return FPE_INTOVF;
		default: return FPE_FLTINV;
		}
	}
	/* SEGV_*, BUS_* and CLD_* share Linux's values. */
	return code;
}

void __darwin_siginfo_from(const struct dw_siginfo *in, siginfo_t *out)
{
	memset(out, 0, sizeof *out);
	out->si_signo = __darwin_sig_from(in->dsi_signo);
	out->si_errno = in->dsi_errno ? __darwin_errno_from(in->dsi_errno) : 0;
	out->si_code = si_code_from(out->si_signo, in->dsi_code);
	switch (out->si_signo) {
	case SIGILL: case SIGFPE: case SIGSEGV: case SIGBUS: case SIGTRAP:
		out->si_addr = in->dsi_addr;
		break;
	case SIGCHLD:
		out->si_pid = in->dsi_pid;
		out->si_uid = in->dsi_uid;
		out->si_status = (out->si_code == CLD_KILLED || out->si_code == CLD_DUMPED ||
		                  out->si_code == CLD_STOPPED)
		                 ? __darwin_sig_from(in->dsi_status) : in->dsi_status;
		break;
	default:
		out->si_pid = in->dsi_pid;
		out->si_uid = in->dsi_uid;
		out->si_value.sival_ptr = in->dsi_value.dsival_ptr;
		break;
	}
}

int __darwin_open_flags(int flags)
{
	int out;
	switch (flags & O_ACCMODE) {
	case O_WRONLY: out = DW_O_WRONLY; break;
	case O_RDWR: out = DW_O_RDWR; break;
	default: out = DW_O_RDONLY; break;
	}
	if (flags & O_CREAT) out |= DW_O_CREAT;
	if (flags & O_EXCL) out |= DW_O_EXCL;
	if (flags & O_NOCTTY) out |= DW_O_NOCTTY;
	if (flags & O_TRUNC) out |= DW_O_TRUNC;
	if (flags & O_APPEND) out |= DW_O_APPEND;
	if (flags & O_NONBLOCK) out |= DW_O_NONBLOCK;
	if ((flags & O_SYNC) == O_SYNC) out |= DW_O_SYNC;
	else if (flags & O_DSYNC) out |= DW_O_DSYNC;
	if (flags & O_DIRECTORY) out |= DW_O_DIRECTORY;
	if (flags & O_NOFOLLOW) out |= DW_O_NOFOLLOW;
	if (flags & O_CLOEXEC) out |= DW_O_CLOEXEC;
	return out;
}

unsigned __darwin_open_flags_from(int dwflags)
{
	unsigned out;
	switch (dwflags & DW_O_ACCMODE) {
	case DW_O_WRONLY: out = O_WRONLY; break;
	case DW_O_RDWR: out = O_RDWR; break;
	default: out = O_RDONLY; break;
	}
	if (dwflags & DW_O_APPEND) out |= O_APPEND;
	if (dwflags & DW_O_NONBLOCK) out |= O_NONBLOCK;
	if (dwflags & DW_O_SYNC) out |= O_SYNC;
	else if (dwflags & DW_O_DSYNC) out |= O_DSYNC;
	return out;
}

int __darwin_at_flags(int flags)
{
	int out = 0;
	if (flags & AT_SYMLINK_NOFOLLOW) out |= DW_AT_SYMLINK_NOFOLLOW;
	if (flags & AT_SYMLINK_FOLLOW) out |= DW_AT_SYMLINK_FOLLOW;
	return out;
}

int __darwin_dirfd(int dirfd, const char *path)
{
	struct __fd *f;
	if (dirfd == AT_FDCWD || (path && path[0] == '/')) return DW_AT_FDCWD;
	f = __fd_get(dirfd);
	if (!f) return -1;
	return __darwin_unbox(f->h);
}

// NOLINTEND(misc-include-cleaner)
