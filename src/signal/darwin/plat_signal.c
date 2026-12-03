/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin implementation of the parts of src/internal/plat_signal.h the
 * POSIX backends use, following src/signal/linux/plat_signal.c: the
 * kernel delivers real signals to one dispatcher, which hands them to the
 * library's own emulation (__raise_internal_info); masks and handler
 * semantics live above this seam.
 *
 * Darwin enters a handler through a user-supplied trampoline named in
 * ___sigaction()'s struct __sigaction (libSystem normally passes its own
 * _sigtramp). The kernel calls it with (catcher, infostyle, signo,
 * siginfo, ucontext, token) in the six argument registers and expects it
 * to finish with __sigreturn(ucontext, infostyle, token); darwin_sigtramp
 * below is that trampoline, so no libSystem code runs on delivery.
 *
 * The wake event is a kqueue holding one EVFILT_USER event where Linux
 * uses an eventfd: like the eventfd it is a descriptor select()'s
 * __plat_wait_multiple() can poll beside real ones, and setting it from a
 * signal handler is a single kevent(2) call. kqueues are not inherited
 * across fork, which matches sigdelivery's own re-initialization in the
 * child.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <string.h>
#include "libc.h"
#include "plat_signal.h"
#include "plat_thread.h"
#include "unsafe_pointer.h"
#include "darwin/kern.h"
#include "darwin/abi.h"
#include "darwin/sync.h"
#include "darwin/xlate.h"

static int sigevent_trigger(int kq)
{
	struct dw_kevent ev;
	memset(&ev, 0, sizeof ev);
	ev.ident = 1;
	ev.filter = DW_EVFILT_USER;
	ev.fflags = DW_NOTE_TRIGGER;
	return __k_kevent(kq, &ev, 1, 0, 0, 0);
}

/* Move an internal descriptor out of the program's way: to the top of
 * the range the process may use (RLIMIT_NOFILE's soft limit, capped at
 * the fd table's size), so it can neither occupy a closed 0/1/2 that a
 * program -- or a spawned child, which creates this at startup -- expects
 * to find closed, nor change which number open() hands out next. */
#define DW_RLIMIT_NOFILE 8

static int move_high(int fd)
{
	unsigned long long lim[2] = {0, 0};
	long top = FD_MAX;
	int nfd;
	if (__k_getrlimit(DW_RLIMIT_NOFILE, lim) == 0 && lim[0] < (unsigned long long)top)
		top = (long)lim[0];
	top -= 16;
	if (top < 3) top = 3;
	nfd = __k_fcntl(fd, DW_F_DUPFD_CLOEXEC, (int)top);
	if (nfd < 0) nfd = __k_fcntl(fd, DW_F_DUPFD_CLOEXEC, 3);
	if (nfd < 0) return fd;
	__k_close(fd);
	return nfd;
}

__plat_handle_t __plat_sigevent_create(int initially_signalled)
{
	struct dw_kevent ev;
	int kq = __k_kqueue();
	if (kq < 0) return __PLAT_HANDLE_NULL;
	__k_fcntl(kq, DW_F_SETFD, DW_FD_CLOEXEC);
	kq = move_high(kq);
	memset(&ev, 0, sizeof ev);
	ev.ident = 1;
	ev.filter = DW_EVFILT_USER;
	ev.flags = DW_EV_ADD | DW_EV_CLEAR;
	if (__k_kevent(kq, &ev, 1, 0, 0, 0) < 0 ||
	    (initially_signalled && sigevent_trigger(kq) < 0) ||
	    __fd_install_at(kq, __darwin_box(kq), O_RDONLY | O_CLOEXEC, __FD_UNKNOWN) < 0) {
		__k_close(kq);
		return __PLAT_HANDLE_NULL;
	}
	return __darwin_box(kq);
}

__plat_handle_t __plat_sigwait_event_create(void)
{
	struct dw_kevent ev;
	int kq = __k_kqueue();
	if (kq < 0) return __PLAT_HANDLE_NULL;
	__k_fcntl(kq, DW_F_SETFD, DW_FD_CLOEXEC);
	kq = move_high(kq);
	if (kq < 3) {
		__k_close(kq);
		return __PLAT_HANDLE_NULL;
	}
	memset(&ev, 0, sizeof ev);
	ev.ident = 1;
	ev.filter = DW_EVFILT_USER;
	ev.flags = DW_EV_ADD | DW_EV_CLEAR;
	if (__k_kevent(kq, &ev, 1, 0, 0, 0) < 0) {
		__k_close(kq);
		return __PLAT_HANDLE_NULL;
	}
	return __darwin_box(kq);
}

void __plat_sigwait_event_close(__plat_handle_t event)
{
	__k_close(__darwin_unbox(event));
}

/* Called from signal handlers: one kevent(2), nothing else. */
int __plat_sigevent_set(__plat_handle_t ev)
{
	int saved = errno;
	if (sigevent_trigger(__darwin_unbox(ev)) < 0) {
		errno = __darwin_errno();
		return -1;
	}
	errno = saved;
	return 0;
}

void __plat_signal_wait(__plat_handle_t wake_event, int has_timeout, long long ticks)
{
	long long magnitude = ticks < 0 ? -ticks : ticks;
	if (wake_event) {
		struct dw_pollfd pfd;
		struct dw_kevent got;
		struct dw_timespec zero = {0, 0};
		long long ms = has_timeout ? (magnitude + 9999) / 10000 : -1;
		pfd.fd = __darwin_unbox(wake_event);
		pfd.events = DW_POLLIN;
		pfd.revents = 0;
		if (!__darwin_run_apcs() &&
		    __k_poll(&pfd, 1, ms > 0x7fffffffLL ? 0x7fffffff : (int)ms) > 0 && (pfd.revents & DW_POLLIN))
			__k_kevent(pfd.fd, 0, 0, &got, 1, &zero);
		__darwin_run_apcs();
		return;
	}
	__darwin_sleep_ns(has_timeout ? magnitude * 100LL : 100000000LL);
}

int __plat_event_peek(__plat_handle_t ev)
{
	struct spicule_darwin_sync *obj = (struct spicule_darwin_sync *)ev;
	int expected = 1;
	return __atomic_compare_exchange_n(&obj->word, &expected, 0, 0,
	                                   __ATOMIC_ACQUIRE, __ATOMIC_RELAXED);
}

static int send_signal(pid_t pid, int sig)
{
	int dwsig = sig ? __darwin_sig_to(sig) : 0;
	if (sig && !dwsig) { errno = EINVAL; return -1; }
	return __k_kill((int)pid, dwsig) < 0 ? __darwin_fail() : 0;
}

int killpg(pid_t group, int sig)
{
	if (group < 0 || group == 1) { errno = EINVAL; return -1; }
	return send_signal(-group, sig);
}

int __plat_process_suspend_self(void)
{
	return send_signal((pid_t)__k_getpid(), SIGSTOP);
}

/* Darwin has no pidfd: a boxed pid is signalled by number, as kill(2)
 * itself does. */
int __plat_process_suspend(__plat_handle_t h)
{
	return send_signal((pid_t)(intptr_t)h, SIGSTOP);
}

int __plat_kill_open(pid_t pid, int want_suspend_resume, __plat_handle_t *out)
{
	(void)want_suspend_resume;
	if (__k_kill((int)pid, 0) < 0) {
		errno = __darwin_errno() == EPERM ? EPERM : ESRCH;
		return -1;
	}
	*out = unsafe_assume_valid_pointer((__plat_handle_t)(intptr_t)pid);
	return 0;
}

int __plat_kill_terminate(__plat_handle_t h, int exitcode)
{
	int sig = __IS_SIGNAL_EXIT(exitcode) ? (exitcode & 0x7f) : SIGKILL;
	return send_signal((pid_t)(intptr_t)h, sig);
}

int __plat_segv_code(void *addr)
{
#if defined(__aarch64__)
	const uintptr_t page_mask = 16383;
#else
	const uintptr_t page_mask = 4095;
#endif
	void *page = unsafe_assume_valid_pointer((void *)((uintptr_t)addr & ~page_mask));
	if (__k_msync(page, page_mask + 1, DW_MS_ASYNC) < 0 && __darwin_errno() == ENOMEM)
		return SEGV_MAPERR;
	return SEGV_ACCERR;
}

static void set_disposition(int sig, uintptr_t disposition)
{
	struct dw_sigaction_in act;
	int dwsig = __darwin_sig_to(sig);
	if (!dwsig) return;
	memset(&act, 0, sizeof act);
	act.handler.disposition = disposition;
	__k_sigaction(dwsig, &act, 0);
}

void __plat_sig_sync_kernel(int sig, int ignore)
{
	set_disposition(sig, ignore ? DW_SIG_IGN : DW_SIG_DFL);
}

void __plat_sig_default_terminate(int sig)
{
	int dwsig = __darwin_sig_to(sig);
	unsigned mask;
	if (!dwsig) return;
	set_disposition(sig, DW_SIG_DFL);
	mask = 1u << (dwsig - 1);
	__k_pthread_sigmask(DW_SIG_UNBLOCK, &mask, 0);
	__k_kill(__k_getpid(), dwsig);
}

#define DW_VM_REGION_BASIC_INFO_64 9
#define DW_VM_REGION_BASIC_INFO_COUNT_64 9u
#define DW_VM_PROT_READ 1
#define DW_VM_PROT_WRITE 2

/* Darwin classifies memory faults differently from POSIX in two places,
 * both measured with this tree's own posix-signal test:
 *   - touching a mapped page whose protection forbids the access raises
 *     SIGBUS, where mprotect.html and mmap.html call for SIGSEGV
 *     (SEGV_ACCERR); SIGBUS is reserved for pages with no backing
 *     object, such as those past the end of a mapped file;
 *   - an address inside a reservation that can never be made accessible
 *     (__PAGEZERO: maximum protection none) is reported SEGV_ACCERR,
 *     though no object is mapped there, which is SEGV_MAPERR.
 * mach_vm_region() on the fault address decides which case applies.
 *
 * On arm64 XNU reports both an undefined instruction and a trapped
 * floating-point exception as SIGILL/ILL_ILLTRP (measured: an FPCR.DZE
 * divide by zero arrives as SIGILL). The exception syndrome register in
 * the signal's machine context says which it was: exception class 0x2C
 * is a trapped floating-point exception, whose ISS flags name the cause
 * (SIGFPE, as fenv.h.html's arithmetic exceptions require), and class 0
 * is an unallocated encoding (ILL_ILLOPC). */
#if defined(__aarch64__)
#define DW_UC_MCONTEXT_OFFSET 48 /* ucontext_t.uc_mcontext, a pointer */
#define DW_MC_ESR_OFFSET 8       /* mcontext64.__es.__esr */
#define ESR_EC(esr) ((esr) >> 26)
#define ESR_EC_UNKNOWN 0x00u
#define ESR_EC_FP_EXC64 0x2cu

static unsigned fault_esr(const void *uctx)
{
	const unsigned char *mc;
	unsigned esr;
	if (!uctx) return ~0u;
	memcpy(&mc, (const unsigned char *)uctx + DW_UC_MCONTEXT_OFFSET, sizeof mc);
	if (!mc) return ~0u;
	memcpy(&esr, mc + DW_MC_ESR_OFFSET, sizeof esr);
	return esr;
}

static int fpe_code(unsigned iss)
{
	if (iss & 0x02u) return FPE_FLTDIV;
	if (iss & 0x04u) return FPE_FLTOVF;
	if (iss & 0x08u) return FPE_FLTUND;
	if (iss & 0x10u) return FPE_FLTRES;
	return FPE_FLTINV;
}
#endif

static void reclassify_fault(siginfo_t *info, const void *uctx) __attribute__((nonnull(1)));
static void reclassify_fault(siginfo_t *info, const void *uctx)
{
	uint64_t addr, size = 0;
	int region[DW_VM_REGION_BASIC_INFO_COUNT_64];
	unsigned count = DW_VM_REGION_BASIC_INFO_COUNT_64;
	__dw_mach_port_t object = 0;
	int prot, maxprot;
#if defined(__aarch64__)
	if (info->si_signo == SIGILL) {
		unsigned esr = fault_esr(uctx);
		if (esr != ~0u && ESR_EC(esr) == ESR_EC_FP_EXC64) {
			info->si_signo = SIGFPE;
			info->si_code = fpe_code(esr & 0x1ffffffu);
		} else if (esr != ~0u && ESR_EC(esr) == ESR_EC_UNKNOWN) {
			info->si_code = ILL_ILLOPC;
		}
		return;
	}
#else
	(void)uctx;
#endif
	if (info->si_signo != SIGSEGV && info->si_signo != SIGBUS) return;
	addr = (uint64_t)(uintptr_t)info->si_addr;
	if (__k_mach_vm_region(mach_task_self_, &addr, &size, DW_VM_REGION_BASIC_INFO_64,
	                       region, &count, &object) != 0 ||
	    addr > (uint64_t)(uintptr_t)info->si_addr) {
		info->si_signo = SIGSEGV;
		info->si_code = SEGV_MAPERR;
		return;
	}
	if (object) __k_mach_port_deallocate(mach_task_self_, object);
	prot = region[0];
	maxprot = region[1];
	if (!(maxprot & (DW_VM_PROT_READ | DW_VM_PROT_WRITE))) {
		info->si_signo = SIGSEGV;
		info->si_code = SEGV_MAPERR;
	} else if (info->si_signo == SIGBUS &&
	           (prot & (DW_VM_PROT_READ | DW_VM_PROT_WRITE)) != (DW_VM_PROT_READ | DW_VM_PROT_WRITE)) {
		info->si_signo = SIGSEGV;
		info->si_code = SEGV_ACCERR;
	}
}

static void darwin_sigtramp(void *catcher, int infostyle, int dwsig,
                            struct dw_siginfo *dwinfo, void *uctx, unsigned long token)
{
	siginfo_t info;
	int saved_errno = errno;
	(void)catcher;
	__darwin_siginfo_from(dwinfo, &info);
	if (!info.si_signo) info.si_signo = __darwin_sig_from(dwsig);
	if (dwsig == DW_SIGEMT) {
		/* An APC wake (see __darwin_install_apc_wake()). Also set the
		 * process wake event, which stays set until consumed, so a
		 * poll() the target enters just after this still returns. */
		__sig_notify_delivery();
		errno = saved_errno;
		__k_sigreturn(uctx, infostyle, token);
		__builtin_trap();
	}
	reclassify_fault(&info, uctx);
	if (info.si_signo) {
		__sig_lock();
		__raise_internal_info(info.si_signo, &info);
		__sig_unlock();
	}
	errno = saved_errno;
	__k_sigreturn(uctx, infostyle, token);
	__builtin_trap();
}

static void dispatch_placeholder(int sig)
{
	(void)sig;
}

void __plat_sig_install_real_handler(int sig)
{
	struct dw_sigaction_in act;
	int dwsig = __darwin_sig_to(sig);
	if (!dwsig) return;
	memset(&act, 0, sizeof act);
	act.handler.function = dispatch_placeholder;
	act.tramp = darwin_sigtramp;
	act.flags = DW_SA_SIGINFO;
	__k_sigaction(dwsig, &act, 0);
}

/* SIGEMT is only ever sent by __plat_thread_queue_apc(), to break one
 * thread out of a blocking call; the trampoline finds no spicule signal
 * for it and returns. Installed without SA_RESTART so that the call
 * reports EINTR instead of resuming. */
void __darwin_install_apc_wake(void)
{
	static int installed;
	struct dw_sigaction_in act;
	if (__atomic_load_n(&installed, __ATOMIC_ACQUIRE)) return;
	memset(&act, 0, sizeof act);
	act.handler.function = dispatch_placeholder;
	act.tramp = darwin_sigtramp;
	act.flags = DW_SA_SIGINFO;
	__k_sigaction(DW_SIGEMT, &act, 0);
	__atomic_store_n(&installed, 1, __ATOMIC_RELEASE);
}

void __plat_sig_install_fault_handlers(void)
{
	static const int fault_sigs[] = { SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP };
	size_t i;
	for (i = 0; i < sizeof fault_sigs / sizeof fault_sigs[0]; i++)
		__plat_sig_install_real_handler(fault_sigs[i]);
}

/* Adopt the kernel mask inherited across exec. Install dispatch first
 * so pending native signals enter the library's blocked-signal queue. */
void __darwin_sigmask_init(void)
{
	unsigned native;
	sigset_t mask;
	int sig;
	if (__k_pthread_sigmask(DW_SIG_SETMASK, 0, &native) < 0 || !native) return;
	__darwin_sigset_from(native, &mask);
	__sig_current_mask_install(&mask);
	for (sig = 1; sig < _NSIG; sig++) {
		struct dw_sigaction_out act;
		if (sigismember(&mask, sig) == 1 &&
		    __k_sigaction(__darwin_sig_to(sig), 0, &act) == 0 &&
		    act.handler.disposition != DW_SIG_IGN)
			__plat_sig_install_real_handler(sig);
	}
	native = __darwin_sigset_to(&mask);
	__k_pthread_sigmask(DW_SIG_UNBLOCK, &native, 0);
}

int __plat_sig_deliverable_to_other_process(void)
{
	return 1;
}

static void stop_event_path(const struct _UNICODE_STRING *name, char *buf, size_t bufsz)
	__attribute__((nonnull(1, 2)));
static void stop_event_path(const struct _UNICODE_STRING *name, char *buf, size_t bufsz)
{
	static const char prefix[] = "/tmp/.spicule-stopev.";
	size_t plen = sizeof(prefix) - 1, i, j = 0;
	size_t n = name->Length / sizeof(unsigned short);
	for (i = 0; i < plen && j < bufsz - 1; i++) buf[j++] = prefix[i];
	for (i = 0; i < n && j < bufsz - 1; i++) {
		unsigned short c = name->Buffer[i];
		buf[j++] = (c == '\\' || c == 0) ? '_' : (char)c;
	}
	buf[j] = 0;
}

static int open_shared_stop_event(const struct _UNICODE_STRING *name, int *created,
                                  struct spicule_darwin_sync **out)
	__attribute__((nonnull(1, 2, 3)));
static int open_shared_stop_event(const struct _UNICODE_STRING *name, int *created,
                                  struct spicule_darwin_sync **out)
{
	char path[128];
	void *p;
	int fd;
	stop_event_path(name, path, sizeof path);
	fd = __k_open(path, DW_O_RDWR | DW_O_CREAT | DW_O_EXCL | DW_O_CLOEXEC, 0600);
	if (fd < 0) {
		*created = 0;
		fd = __k_open(path, DW_O_RDWR | DW_O_CLOEXEC, 0);
		if (fd < 0) return __darwin_fail();
	} else {
		*created = 1;
		__k_ftruncate(fd, sizeof(struct spicule_darwin_sync));
	}
	p = __k_mmap(0, sizeof(struct spicule_darwin_sync), DW_PROT_READ | DW_PROT_WRITE,
	             DW_MAP_SHARED, fd, 0);
	if (p == DW_MAP_FAILED) {
		int e = __darwin_errno();
		__k_close(fd);
		errno = e;
		return -1;
	}
	__k_close(fd);
	*out = unsafe_assume_valid_pointer((struct spicule_darwin_sync *)p);
	__atomic_store_n(&(*out)->shared, 1, __ATOMIC_RELAXED);
	if (*created) {
		(*out)->word = 0;
		(*out)->max = 0;
		(*out)->kind = SPICULE_DW_SYNC_EVENT;
	}
	return 0;
}

__plat_handle_t __plat_stop_event_create(const struct _UNICODE_STRING *name)
{
	struct spicule_darwin_sync *obj;
	int created;
	if (open_shared_stop_event(name, &created, &obj) < 0) return __PLAT_HANDLE_NULL;
	return (__plat_handle_t)obj;
}

int __plat_stop_event_probe(const struct _UNICODE_STRING *name, __plat_handle_t *out,
                            int *already_existed)
{
	struct spicule_darwin_sync *obj;
	int created;
	if (open_shared_stop_event(name, &created, &obj) < 0) return -1;
	*out = (__plat_handle_t)obj;
	*already_existed = !created;
	return 0;
}

/* Darwin keeps a process's ignored and caught signal sets in the
 * extern_proc that sysctl(KERN_PROC_PID) returns, where Linux exposes
 * them as /proc/<pid>/status's SigIgn/SigCgt. Offsets are from the SDK's
 * <sys/sysctl.h> struct kinfo_proc (648 bytes on both arm64 and x86_64). */
#define DW_CTL_KERN 1
#define DW_KERN_PROC 14
#define DW_KERN_PROC_PID 1
#define DW_KINFO_PROC_SIZE 648
#define DW_KINFO_P_SIGIGNORE 232
#define DW_KINFO_P_SIGCATCH 236

int __plat_sig_remote_disposition_nondefault(pid_t pid, int sig)
{
	unsigned char kp[DW_KINFO_PROC_SIZE];
	int mib[4] = { DW_CTL_KERN, DW_KERN_PROC, DW_KERN_PROC_PID, 0 };
	size_t len = sizeof kp;
	unsigned ignore, catch_set, bit;
	int dwsig = __darwin_sig_to(sig);
	if (pid <= 0 || !dwsig) return 0;
	mib[3] = (int)pid;
	memset(kp, 0, sizeof kp);
	if (__darwin_sysctl(mib, 4, kp, &len) < 0 || len < sizeof kp) return 0;
	memcpy(&ignore, kp + DW_KINFO_P_SIGIGNORE, sizeof ignore);
	memcpy(&catch_set, kp + DW_KINFO_P_SIGCATCH, sizeof catch_set);
	bit = 1u << (dwsig - 1);
	return ((ignore | catch_set) & bit) != 0;
}

// NOLINTEND(misc-include-cleaner)
