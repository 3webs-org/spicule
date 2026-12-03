/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin implementation of src/internal/plat_process.h, mirroring
 * src/process/linux/plat_process.c: a process handle is the child's pid,
 * wait4() reaps it into a small cache of exit codes and CPU times, and
 * spawn is fork + descriptor shuffle + execve with a close-on-exec pipe
 * that carries an exec failure's errno back to the parent.
 *
 * libsystem_kernel's __fork() is the bare system call. libSystem's fork()
 * repairs the child's Mach state afterwards, and so does this backend:
 * _mach_fork_child() refreshes mach_task_self_, and
 * __darwin_thread_reset_after_fork() drops the parent's cached MIG reply
 * port -- measured: without that, every MIG call in the child fails with
 * MACH_SEND_INVALID_REPLY.
 * The spawn child only makes BSD system calls before execve(), so it
 * needs none of that.
 *
 * Wait statuses use the same bit layout on Darwin as on Linux; only the
 * terminating signal's number needs translating.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include "libc.h"
#include "plat_process.h"
#include "plat_unistd.h"
#include "unsafe_pointer.h"
#include "darwin/kern.h"
#include "darwin/abi.h"
#include "darwin/xlate.h"

#define DW_WNOHANG 1

static int unbox_pid(__plat_handle_t h)
{
	intptr_t encoded_pid = (intptr_t)h;
	return (int)encoded_pid;
}
static __plat_handle_t box_pid(int pid)
{
	return unsafe_assume_valid_pointer((__plat_handle_t)(intptr_t)pid);
}

int __plat_is_program(const char *path)
{
	struct dw_stat st;
	int fd = __k_open(path, DW_O_RDONLY | DW_O_CLOEXEC);
	int ok;
	if (fd < 0) return 0;
	ok = __k_fstat(fd, &st) == 0;
	__k_close(fd);
	if (!ok || (st.st_mode & DW_S_IFMT) != DW_S_IFREG) return 0;
	return (st.st_mode & 0111) != 0;
}

int __plat_process_fork(struct __plat_fork_result *out)
{
	int pid = __k_fork();
	if (pid < 0) return __darwin_fail();
	if (pid == 0) {
		__k_mach_fork_child();
		__darwin_thread_reset_after_fork();
		return __PLAT_FORK_CHILD;
	}
	out->process = box_pid(pid);
	out->thread = __PLAT_HANDLE_NULL;
	out->usage = __PLAT_HANDLE_NULL;
	out->pid = pid;
	return __PLAT_FORK_PARENT;
}

#define REAP_CACHE_MAX 256
struct reap_entry {
	int pid;
	int code;
	unsigned long long ktime100ns;
	unsigned long long utime100ns;
};
static struct reap_entry reap_cache[REAP_CACHE_MAX];

static struct reap_entry *reap_find(int pid)
{
	int i;
	for (i = 0; i < REAP_CACHE_MAX; i++)
		if (reap_cache[i].pid == pid) return &reap_cache[i];
	return 0;
}

static struct reap_entry *reap_alloc(int pid)
{
	int i;
	for (i = 0; i < REAP_CACHE_MAX; i++)
		if (!reap_cache[i].pid) { reap_cache[i].pid = pid; return &reap_cache[i]; }
	return 0;
}

struct dw_rusage_times {
	struct dw_timeval utime, stime;
	long rest[14];
};

static unsigned long long tv_to_100ns(const struct dw_timeval *tv) __attribute__((nonnull(1)));
static unsigned long long tv_to_100ns(const struct dw_timeval *tv)
{
	return (unsigned long long)tv->tv_sec * 10000000ULL + (unsigned long long)tv->tv_usec * 10ULL;
}

int __plat_process_wait(__plat_handle_t h, int mode)
{
	int pid = unbox_pid(h);
	int status = 0, ret;
	struct dw_rusage_times ru;
	struct reap_entry *e;
	if (reap_find(pid)) return 1;
	memset(&ru, 0, sizeof ru);
	ret = __k_wait4(pid, &status, mode == __PLAT_WAIT_BLOCK ? 0 : DW_WNOHANG, &ru);
	if (ret == 0 && mode == __PLAT_WAIT_POLL) {
		__darwin_sleep_ns(10000000LL);
		return 0;
	}
	if (ret < 0) return __darwin_fail();
	if (ret == 0) return 0;
	e = reap_alloc(pid);
	if (!e) return 1;
	if ((status & 0177) != 0 && (status & 0177) != 0177)
		e->code = __ENCODE_SIGNAL_EXIT(__darwin_sig_from(status & 0177));
	else
		e->code = (status >> 8) & 0xff;
	e->ktime100ns = tv_to_100ns(&ru.stime);
	e->utime100ns = tv_to_100ns(&ru.utime);
	return 1;
}

int __darwin_process_wait_handle(__plat_handle_t h)
{
	return __plat_process_wait(h, __PLAT_WAIT_BLOCK) < 0 ? -1 : 0;
}

int __plat_process_exit_code(__plat_handle_t h, int *code)
{
	struct reap_entry *e = reap_find(unbox_pid(h));
	if (!e) { errno = ECHILD; return -1; }
	*code = e->code;
	return 0;
}

int __plat_process_times(__plat_handle_t h, __plat_handle_t usage,
                         unsigned long long *ktime100ns, unsigned long long *utime100ns)
{
	struct reap_entry *e = reap_find(unbox_pid(h));
	(void)usage;
	if (!e) { errno = ECHILD; return -1; }
	*ktime100ns = e->ktime100ns;
	*utime100ns = e->utime100ns;
	return 0;
}

void __plat_process_reap_release(__plat_handle_t h)
{
	struct reap_entry *e = reap_find(unbox_pid(h));
	if (e) e->pid = 0;
}

void __plat_process_close(__plat_handle_t h)
{
	(void)h;
}

int __plat_process_resume(__plat_handle_t h)
{
	return __k_kill(unbox_pid(h), DW_SIGCONT) < 0 ? __darwin_fail() : 0;
}

struct fd_move {
	int target;
	int mv;
	int orig;
};

_Noreturn static void spawn_child_fail(int pipe_w, int e)
{
	__k_write(pipe_w, &e, sizeof e);
	__k_close(pipe_w);
	for (;;) __k_exit(127);
}

/* In the child: move every source descriptor above the highest target
 * first, so no dup2() can clobber a source another target still needs,
 * then install each target and close the temporaries. */
_Noreturn static void spawn_child(int pipe_w, const char *path, char *const argv[],
                                  char *const envp[], const __plat_handle_t std[3],
                                  int nice_value, unsigned signal_mask)
{
	struct fd_move fm[3 + 64];
	const struct __spawn_dup2_target *extra;
	int i, ntotal, extra_n = 0, max_target = 2;
	extra = __spawn_pending_dup2s(&extra_n);
	if (extra_n > 64) spawn_child_fail(pipe_w, ENOMEM);
	ntotal = 3 + extra_n;
	for (i = 0; i < 3; i++) {
		fm[i].target = i;
		fm[i].orig = std[i] ? __darwin_unbox(std[i]) : -1;
	}
	for (i = 0; i < extra_n; i++) {
		fm[3 + i].target = extra[i].fd;
		fm[3 + i].orig = __darwin_unbox(extra[i].h);
		if (extra[i].fd > max_target) max_target = extra[i].fd;
	}
	if (pipe_w > max_target) max_target = pipe_w;
	for (i = 0; i < ntotal; i++) {
		fm[i].mv = fm[i].orig;
		if (fm[i].mv >= 0 && fm[i].mv <= max_target) {
			int t = __k_fcntl(fm[i].mv, DW_F_DUPFD, max_target + 1);
			if (t < 0) spawn_child_fail(pipe_w, __darwin_errno());
			fm[i].mv = t;
		}
	}
	for (i = 0; i < ntotal; i++) {
		if (fm[i].mv < 0) __k_close(fm[i].target);
		else if (__k_dup2(fm[i].mv, fm[i].target) < 0 ||
		         __k_fcntl(fm[i].target, DW_F_SETFD, 0) < 0)
			spawn_child_fail(pipe_w, __darwin_errno());
	}
	for (i = 0; i < ntotal; i++)
		if (fm[i].mv >= 0 && fm[i].mv != fm[i].target && fm[i].mv != fm[i].orig)
			__k_close(fm[i].mv);
	if (nice_value >= 0 && __k_setpriority(DW_PRIO_PROCESS, 0, nice_value) < 0)
		spawn_child_fail(pipe_w, __darwin_errno());
	if (__k_pthread_sigmask(DW_SIG_SETMASK, &signal_mask, 0) < 0)
		spawn_child_fail(pipe_w, __darwin_errno());
	__k_execve(path, argv, envp);
	spawn_child_fail(pipe_w, __darwin_errno());
}

int __plat_process_spawn(const char *path, char *const argv[], char *const envp[],
                         const __plat_handle_t std[3], __plat_handle_t *out_process,
                         __plat_handle_t *out_usage, int replace)
{
	__plat_handle_t rp, wp;
	int pipe_r, pipe_w, pid, e = 0, nice_value = -1;
	const sigset_t *requested = __spawn_pending_sigmask();
	sigset_t inherited;
	unsigned signal_mask;
	ssize_t n;
	(void)replace;
	if (!requested) {
		__sig_current_mask_copy(&inherited);
		requested = &inherited;
	}
	signal_mask = __darwin_sigset_to(requested);
	if (__plat_pipe(&rp, &wp, 0, 0) < 0) return -1;
	pipe_r = __darwin_unbox(rp);
	pipe_w = __darwin_unbox(wp);
	__spawn_pending_priority(&nice_value);
	pid = __k_fork();
	if (pid < 0) {
		int err = __darwin_errno();
		__k_close(pipe_r);
		__k_close(pipe_w);
		errno = err;
		return -1;
	}
	if (pid == 0) {
		__k_close(pipe_r);
		spawn_child(pipe_w, path, argv, envp, std, nice_value, signal_mask);
	}
	__k_close(pipe_w);
	do n = __k_read(pipe_r, &e, sizeof e);
	while (n < 0 && __darwin_errno() == EINTR);
	__k_close(pipe_r);
	if (n == (ssize_t)sizeof e) {
		int status;
		__k_wait4(pid, &status, 0, 0);
		errno = e;
		return -1;
	}
	*out_process = box_pid(pid);
	*out_usage = __PLAT_HANDLE_NULL;
	return pid;
}

int __plat_process_exec(const char *path, char *const argv[], char *const envp[])
{
	sigset_t logical, all;
	unsigned mask, previous;
	int error;

	/* Replace the native bits libc represents, including the kernel's
	 * temporary self-block while executing an emulated SA_NODEFER handler.
	 * Keep Darwin-only bits that have no corresponding logical signal. */
	if (__k_pthread_sigmask(DW_SIG_SETMASK, 0, &previous) < 0)
		return __darwin_fail();
	__sig_current_mask_copy(&logical);
	sigfillset(&all);
	mask = __darwin_sigset_to(&logical) | (previous & ~__darwin_sigset_to(&all));
	if (mask != previous && __k_pthread_sigmask(DW_SIG_SETMASK, &mask, 0) < 0)
		return __darwin_fail();
	__k_execve(path, argv, envp);
	error = __darwin_errno();
	if (mask != previous) __k_pthread_sigmask(DW_SIG_SETMASK, &previous, 0);
	errno = error;
	return -1;
}

// NOLINTEND(misc-include-cleaner)
