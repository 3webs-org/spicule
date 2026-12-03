/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * The Darwin backend's whole contract with the operating system: the
 * libsystem_kernel.dylib functions it calls, the way the NT backend's
 * contract is tools/ntdll.def.
 *
 * libsystem_kernel is the lowest layer Apple supports calling. The XNU
 * syscall numbers beneath it are private and have changed under programs
 * that used them directly, and arm64 macOS refuses to exec a static image
 * at all, so dyld and libSystem are always loaded. spicule calls nothing
 * else in libSystem.
 *
 * spicule defines read(), open(), mmap() and most of the other names
 * exported here itself, so these cannot be link-time imports: the static
 * linker binds a reference to the definition in libc.a, never to the
 * dylib. Each import is instead a function pointer, __k_<name>, filled in
 * at startup by __darwin_kimport_init() (src/internal/darwin/kimport.c),
 * which walks libsystem_kernel's own export trie. A name the running
 * system does not export resolves to a stub that fails with ENOSYS, so a
 * missing import fails one call rather than the whole image.
 *
 * Variadic functions (open, fcntl, ioctl, ...) keep their `...`: arm64
 * Darwin passes anonymous arguments on the stack, so calling one through
 * a fixed-argument pointer would hand it garbage for the optional
 * argument.
 *
 * Cancellable wrappers are imported as their $NOCANCEL variants where one
 * exists. spicule implements pthread cancellation itself; the plain
 * wrappers would consult libsystem_pthread's cancellation state.
 */
/* C library internals and platform ABI fields intentionally use the
 * implementation-reserved namespace so they cannot collide with users.
 */
// NOLINTBEGIN(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

#ifndef _SPICULE_DARWIN_KERN_H
#define _SPICULE_DARWIN_KERN_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <errno.h>
#include "plat_handle.h"
#include "unsafe_pointer.h"

/* Darwin-ABI types that differ from spicule's own public ones. */
typedef unsigned int __dw_mach_port_t;
typedef int __dw_kern_return_t;
struct dw_stat;
struct dw_statfs;
struct dw_timespec;
struct dw_pollfd;
struct dw_kevent;
struct dw_timeval;
struct dw_itimerval;
struct dw_sigaction_in;
struct dw_sigaction_out;

/* x86_64 kept the 32-bit-inode stat family under the plain names; the
 * 64-bit-inode ones (the only ones on arm64) carry a $INODE64 suffix. */
#if defined(__x86_64__)
#define DW_INODE64 "$INODE64"
#else
#define DW_INODE64 ""
#endif

#define SPICULE_DARWIN_IMPORTS(K) \
	K(int *, error, "___error", (void)) \
	K(void, exit, "__exit", (int)) \
	K(int, close, "_close$NOCANCEL", (int)) \
	K(ssize_t, read, "_read$NOCANCEL", (int, void *, size_t)) \
	K(ssize_t, write, "_write$NOCANCEL", (int, const void *, size_t)) \
	K(ssize_t, pread, "_pread$NOCANCEL", (int, void *, size_t, long long)) \
	K(ssize_t, pwrite, "_pwrite$NOCANCEL", (int, const void *, size_t, long long)) \
	K(long long, lseek, "_lseek", (int, long long, int)) \
	K(int, dup, "_dup", (int)) \
	K(int, dup2, "_dup2", (int, int)) \
	K(int, fcntl, "_fcntl$NOCANCEL", (int, int, ...)) \
	K(int, ioctl, "_ioctl", (int, unsigned long, ...)) \
	K(int, open, "_open$NOCANCEL", (const char *, int, ...)) \
	K(int, openat, "_openat$NOCANCEL", (int, const char *, int, ...)) \
	K(void *, mmap, "_mmap", (void *, size_t, int, int, int, long long)) \
	K(int, munmap, "_munmap", (void *, size_t)) \
	K(int, mprotect, "_mprotect", (void *, size_t, int)) \
	K(int, madvise, "_madvise", (void *, size_t, int)) \
	K(int, msync, "_msync$NOCANCEL", (void *, size_t, int)) \
	K(int, mlock, "_mlock", (const void *, size_t)) \
	K(int, munlock, "_munlock", (const void *, size_t)) \
	K(int, fstat, "_fstat" DW_INODE64, (int, struct dw_stat *)) \
	K(ssize_t, getdirentries64, "___getdirentries64", (int, void *, size_t, long long *)) \
	K(int, renameat, "_renameat", (int, const char *, int, const char *)) \
	K(int, flock, "_flock", (int, int)) \
	K(int, fstatat, "_fstatat" DW_INODE64, (int, const char *, struct dw_stat *, int)) \
	K(int, fstatfs, "_fstatfs" DW_INODE64, (int, struct dw_statfs *)) \
	K(int, statfs, "_statfs" DW_INODE64, (const char *, struct dw_statfs *)) \
	K(int, fchmod, "_fchmod", (int, unsigned short)) \
	K(int, fchmodat, "_fchmodat", (int, const char *, unsigned short, int)) \
	K(unsigned short, umask, "_umask", (unsigned short)) \
	K(int, mkdirat, "_mkdirat", (int, const char *, unsigned short)) \
	K(int, mknodat, "_mknodat", (int, const char *, unsigned short, int)) \
	K(int, futimens, "_futimens", (int, const struct dw_timespec *)) \
	K(int, utimensat, "_utimensat", (int, const char *, const struct dw_timespec *, int)) \
	K(int, getpid, "_getpid", (void)) \
	K(int, fork, "___fork", (void)) \
	K(void, mach_fork_child, "__mach_fork_child", (void)) \
	K(int, execve, "_execve", (const char *, char *const *, char *const *)) \
	K(int, wait4, "___wait4_nocancel", (int, int *, int, void *)) \
	K(int, getppid, "_getppid", (void)) \
	K(int, syscall, "_syscall", (int, ...)) \
	K(void, sync, "_sync", (void)) \
	K(int, acct, "_acct", (const char *)) \
	K(unsigned, getuid, "_getuid", (void)) \
	K(unsigned, getgid, "_getgid", (void)) \
	K(unsigned, geteuid, "_geteuid", (void)) \
	K(unsigned, getegid, "_getegid", (void)) \
	K(int, setuid, "_setuid", (unsigned)) \
	K(int, setgid, "_setgid", (unsigned)) \
	K(int, setreuid, "_setreuid", (unsigned, unsigned)) \
	K(int, setregid, "_setregid", (unsigned, unsigned)) \
	K(int, seteuid, "_seteuid", (unsigned)) \
	K(int, setegid, "_setegid", (unsigned)) \
	K(int, setpgid, "_setpgid", (int, int)) \
	K(int, getpgid, "_getpgid", (int)) \
	K(int, getsid, "_getsid", (int)) \
	K(int, shmget, "_shmget", (int, size_t, int)) \
	K(void *, shmat, "_shmat", (int, const void *, int)) \
	K(int, shmdt, "_shmdt", (const void *)) \
	K(int, shmctl, "_shmctl", (int, int, void *)) \
	K(int, msgget, "_msgget", (int, int)) \
	K(int, msgsnd, "_msgsnd$NOCANCEL", (int, const void *, size_t, int)) \
	K(ssize_t, msgrcv, "_msgrcv$NOCANCEL", (int, void *, size_t, long, int)) \
	K(int, msgctl, "_msgctl", (int, int, void *)) \
	K(int, semget, "_semget", (int, int, int)) \
	K(int, semop, "_semop", (int, void *, size_t)) \
	K(int, semctl, "_semctl", (int, int, int, ...)) \
	K(int, getlogin, "___getlogin", (char *, unsigned)) \
	K(int, setsid, "_setsid", (void)) \
	K(int, fchownat, "_fchownat", (int, const char *, unsigned, unsigned, int)) \
	K(int, fchown, "_fchown", (int, unsigned, unsigned)) \
	K(int, unlinkat, "_unlinkat", (int, const char *, int)) \
	K(int, linkat, "_linkat", (int, const char *, int, const char *, int)) \
	K(ssize_t, readlinkat, "_readlinkat", (int, const char *, char *, size_t)) \
	K(int, symlinkat, "_symlinkat", (const char *, int, const char *)) \
	K(int, faccessat, "_faccessat", (int, const char *, int, int)) \
	K(int, chdir, "_chdir", (const char *)) \
	K(int, fchdir, "_fchdir", (int)) \
	K(int, pipe, "_pipe", (int *)) \
	K(int, pipe2, "_pipe2", (int *, int)) \
	K(int, getrusage, "_getrusage", (int, void *)) \
	K(int, socket, "_socket", (int, int, int)) \
	K(int, socketpair, "_socketpair", (int, int, int, int *)) \
	K(int, bind, "_bind", (int, const void *, unsigned)) \
	K(int, connect, "_connect$NOCANCEL", (int, const void *, unsigned)) \
	K(int, listen, "_listen", (int, int)) \
	K(int, accept, "_accept$NOCANCEL", (int, void *, unsigned *)) \
	K(int, getsockname, "_getsockname", (int, void *, unsigned *)) \
	K(int, getpeername, "_getpeername", (int, void *, unsigned *)) \
	K(int, shutdown, "_shutdown", (int, int)) \
	K(int, getsockopt, "_getsockopt", (int, int, int, void *, unsigned *)) \
	K(int, setsockopt, "_setsockopt", (int, int, int, const void *, unsigned)) \
	K(ssize_t, recvfrom, "_recvfrom$NOCANCEL", (int, void *, size_t, int, void *, unsigned *)) \
	K(ssize_t, sendto, "_sendto$NOCANCEL", (int, const void *, size_t, int, const void *, unsigned)) \
	K(int, getpriority, "_getpriority", (int, unsigned)) \
	K(int, setpriority, "_setpriority", (int, unsigned, int)) \
	K(int, getrlimit, "_getrlimit", (int, unsigned long long *)) \
	K(int, setrlimit, "_setrlimit", (int, const unsigned long long *)) \
	K(int, settimeofday, "___settimeofday", (const struct dw_timeval *, const void *)) \
	K(int, adjtime, "_adjtime", (const struct dw_timeval *, struct dw_timeval *)) \
	K(int, getitimer, "_getitimer", (int, struct dw_itimerval *)) \
	K(int, setitimer, "_setitimer", (int, const struct dw_itimerval *, struct dw_itimerval *)) \
	K(uint64_t, mach_continuous_time, "_mach_continuous_time", (void)) \
	K(__dw_kern_return_t, mach_timebase_info, "_mach_timebase_info", (unsigned *)) \
	K(int, kill, "_kill", (int, int)) \
	K(int, pthread_kill, "___pthread_kill", (__dw_mach_port_t, int)) \
	K(int, sigaction, "___sigaction", (int, const struct dw_sigaction_in *, struct dw_sigaction_out *)) \
	K(int, pthread_sigmask, "___pthread_sigmask", (int, const unsigned *, unsigned *)) \
	K(int, sigreturn, "___sigreturn", (void *, int, unsigned long)) \
	K(int, sysctl_raw, "___sysctl", (int *, unsigned, void *, size_t *, void *, size_t)) \
	K(int, poll, "_poll$NOCANCEL", (struct dw_pollfd *, unsigned, int)) \
	K(int, kqueue, "_kqueue", (void)) \
	K(int, kevent, "_kevent", (int, const struct dw_kevent *, int, struct dw_kevent *, int, const struct dw_timespec *)) \
	K(int, semwait_signal, "___semwait_signal_nocancel", (__dw_mach_port_t, __dw_mach_port_t, int, int, long long, int)) \
	K(__dw_kern_return_t, semaphore_create, "_semaphore_create", (__dw_mach_port_t, __dw_mach_port_t *, int, int)) \
	K(int, ftruncate, "_ftruncate", (int, long long)) \
	K(int, fsync, "_fsync$NOCANCEL", (int)) \
	K(int, ulock_wait2, "___ulock_wait2", (uint32_t, void *, uint64_t, uint64_t, uint64_t)) \
	K(int, ulock_wake, "___ulock_wake", (uint32_t, void *, uint64_t)) \
	K(uint64_t, thread_selfid, "___thread_selfid", (void)) \
	K(int, thread_set_tsd_base, "__thread_set_tsd_base", (void *)) \
	K(__dw_mach_port_t, mach_thread_self, "_mach_thread_self", (void)) \
	K(void, mig_dealloc_reply_port, "_mig_dealloc_reply_port", (__dw_mach_port_t)) \
	K(__dw_kern_return_t, thread_create, "_thread_create", (__dw_mach_port_t, __dw_mach_port_t *)) \
	K(__dw_kern_return_t, thread_create_running, "_thread_create_running", (__dw_mach_port_t, int, unsigned *, unsigned, __dw_mach_port_t *)) \
	K(__dw_kern_return_t, thread_get_state, "_thread_get_state", (__dw_mach_port_t, int, unsigned *, unsigned *)) \
	K(__dw_kern_return_t, thread_set_state, "_thread_set_state", (__dw_mach_port_t, int, unsigned *, unsigned)) \
	K(__dw_kern_return_t, thread_resume, "_thread_resume", (__dw_mach_port_t)) \
	K(__dw_kern_return_t, thread_suspend, "_thread_suspend", (__dw_mach_port_t)) \
	K(__dw_kern_return_t, thread_terminate, "_thread_terminate", (__dw_mach_port_t)) \
	K(__dw_kern_return_t, thread_abort_safely, "_thread_abort_safely", (__dw_mach_port_t)) \
	K(__dw_kern_return_t, thread_info, "_thread_info", (__dw_mach_port_t, int, int *, unsigned *)) \
	K(__dw_kern_return_t, mach_port_deallocate, "_mach_port_deallocate", (__dw_mach_port_t, __dw_mach_port_t)) \
	K(__dw_kern_return_t, mach_port_mod_refs, "_mach_port_mod_refs", (__dw_mach_port_t, __dw_mach_port_t, int, int)) \
	K(__dw_kern_return_t, swtch_pri, "_swtch_pri", (int)) \
	K(__dw_kern_return_t, mach_vm_region, "_mach_vm_region", (__dw_mach_port_t, uint64_t *, uint64_t *, int, int *, unsigned *, __dw_mach_port_t *)) \
	K(__dw_kern_return_t, mach_get_times, "_mach_get_times", (uint64_t *, uint64_t *, struct dw_timespec *)) \
	K(int, getentropy, "_getentropy", (void *, size_t)) \
	K(int, sysctlbyname_raw, "___sysctlbyname", (const char *, size_t, void *, size_t *, void *, size_t))

#define SPICULE_DARWIN_K_DECL(ret, name, sym, params) extern ret (*__k_##name) params;
SPICULE_DARWIN_IMPORTS(SPICULE_DARWIN_K_DECL)
#undef SPICULE_DARWIN_K_DECL

/* The task's own port: libsystem_kernel's exported variable, one of the
 * two link-time imports (see darwin/kimport.c). */
extern __dw_mach_port_t mach_task_self_;

/* Resolve every import. Called first thing by crt/darwin/crt1.c, before
 * anything else in the library runs. Returns 0, or -1 when
 * libsystem_kernel itself could not be located. */
int __darwin_kimport_init(void);

/* dyld's "apple" strings (key=value, NULL-terminated), kept by
 * crt/darwin/crt1.c: executable_path= names the program's own file. */
extern char **__darwin_apple;

/* crt/darwin/crt1.c: seed __stack_chk_guard (src/exit/darwin/stack_chk.c). */
void __darwin_stack_chk_init(void);
/* The compiler's stack-protector failure hook, defined by spicule. */
_Noreturn void __stack_chk_fail(void);
/* src/thread/darwin/plat_thread.c: install the SIGEMT handler APC wakes
 * use (src/signal/darwin/plat_signal.c). */
void __darwin_install_apc_wake(void);
void __darwin_sigmask_init(void);

/* The pending libsystem_kernel errno, translated to spicule's numbering. */
int __darwin_errno(void);
int __darwin_errno_from(int darwin_errno);

/* Store the translated libsystem_kernel errno into errno and return -1:
 * the tail of every failing backend call. */
static inline int __darwin_fail(void)
{
	errno = __darwin_errno();
	return -1;
}

/* sysctl(3) by MIB or by name over the raw ___sysctl/___sysctlbyname
 * syscalls (libSystem's sysctl()/sysctlbyname() wrappers live in
 * libsystem_c). Return 0 or -1 with spicule errno set. */
int __darwin_sysctl(int *mib, unsigned n, void *old, size_t *oldlen)
	__attribute__((nonnull(1)));
int __darwin_sysctlbyname(const char *name, void *old, size_t *oldlen)
	__attribute__((nonnull(1)));

/* Sleep for ns nanoseconds; returns early with -EINTR if a signal
 * handler ran (src/time/darwin/plat_time.c). */
int __darwin_sleep_ns(long long ns);

/* Wait for the child named by a boxed-pid handle to exit
 * (src/process/darwin/plat_process.c). */
int __darwin_process_wait_handle(__plat_handle_t h);

/* Run the APCs __plat_thread_queue_apc() queued for the calling thread;
 * returns how many ran. Called by every alertable wait when it wakes
 * (src/thread/darwin/plat_thread.c, src/signal/darwin/plat_signal.c). */
int __darwin_run_apcs(void);

/* Repair per-thread Mach state in a forked child
 * (src/thread/darwin/plat_thread.c). */
void __darwin_thread_reset_after_fork(void);

/* Darwin fds are small ints and 0 is valid; a handle is fd + 1 so that
 * __PLAT_HANDLE_NULL never names a real descriptor (as on Linux). */
static inline int __darwin_unbox(__plat_handle_t h)
{
	return (int)((intptr_t)h - 1);
}
static inline __plat_handle_t __darwin_box(int fd)
{
	return unsafe_assume_valid_pointer((__plat_handle_t)((intptr_t)fd + 1));
}

#endif

// NOLINTEND(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)
