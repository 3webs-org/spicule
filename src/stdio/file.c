/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * FILE* lifetime: fopen/fdopen/freopen/fclose, the three standard
 * streams, and __stdio_exit, which exit() calls to flush and close
 * whatever is still open.  Every FILE that fopen/fdopen/fmemopen hands
 * out is linked into __stdio_files so __stdio_exit can find it without
 * the caller having to remember to.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#define _GNU_SOURCE // NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp) -- GNU feature-test macro has its specified reserved spelling
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include "stdio_impl.h"
#include "plat_thread.h"

static FILE *stdio_files;
static volatile int stdio_list_lock;

static unsigned char stdin_buf[BUFSIZ], stdout_buf[BUFSIZ];

static FILE stdin_f  = { .fd = 0, .bufmode = _IOFBF, .user_buf = 1, .readable = 1, .buf = stdin_buf,  .bufsz = sizeof stdin_buf,  .no_close = 1 }; // NOLINT(cert-fio38-c,misc-non-copyable-objects) -- the stdio implementation owns this backing object; no FILE is copied
static FILE stdout_f = { .fd = 1, .bufmode = _IOLBF, .user_buf = 1, .writable = 1, .buf = stdout_buf, .bufsz = sizeof stdout_buf, .no_close = 1 }; // NOLINT(cert-fio38-c,misc-non-copyable-objects) -- the stdio implementation owns this backing object; no FILE is copied
static FILE stderr_f = { .fd = 2, .bufmode = _IONBF, .writable = 1, .no_close = 1 }; // NOLINT(cert-fio38-c,misc-non-copyable-objects) -- the stdio implementation owns this backing object; no FILE is copied

FILE *const stdin = &stdin_f;
FILE *const stdout = &stdout_f;
FILE *const stderr = &stderr_f;

/* The PE build uses TinyCC, which does not provide the GCC atomic
 * builtins. Use the same 32-bit primitives as the pthread locks. */
static int atomic_compare(volatile int *address, int expected, int desired)
{
#if defined(__i386__) || defined(__x86_64__)
	int previous;
	__asm__ __volatile__("lock; cmpxchgl %2, %1"
	    : "=a"(previous), "+m"(*address)
	    : "r"(desired), "0"(expected) : "memory");
	return previous;
#elif defined(__aarch64__) && defined(_WIN32)
	extern int __spicule_aarch64_cas32(volatile int *, int, int);
	return __spicule_aarch64_cas32(address, expected, desired);
#else
	__atomic_compare_exchange_n(address, &expected, desired, 0,
	    __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
	return expected;
#endif
}

static int atomic_add(volatile int *address, int change)
{
#if defined(__i386__) || defined(__x86_64__)
	__asm__ __volatile__("lock; xaddl %0, %1"
	    : "+r"(change), "+m"(*address) : : "memory");
	return change;
#elif defined(__aarch64__) && defined(_WIN32)
	extern int __spicule_aarch64_xadd32(volatile int *, int);
	return __spicule_aarch64_xadd32(address, change);
#else
	return __atomic_fetch_add(address, change, __ATOMIC_SEQ_CST);
#endif
}

static int atomic_word(volatile int *address)
{
#if defined(__i386__) || defined(__x86_64__)
	int value;
	/* An aligned x86 word load is indivisible. The memory clobber also
	 * stops the compiler from moving surrounding operations across it. */
	__asm__ __volatile__("movl %1, %0" : "=r"(value) : "m"(*address) : "memory");
	return value;
#elif defined(__aarch64__) && defined(_WIN32)
	return atomic_compare(address, 0, 0);
#else
	return __atomic_load_n(address, __ATOMIC_SEQ_CST);
#endif
}

static int try_list_lock(void)
{
	return atomic_compare(&stdio_list_lock, 0, 1) == 0;
}

static void lock_list(void)
{
	while (!try_list_lock())
		__plat_shared_word_wait(&stdio_list_lock, 1, 100000);
}

static void unlock_list(void)
{
	(void)atomic_compare(&stdio_list_lock, 1, 0);
	__plat_shared_word_wake(&stdio_list_lock, 0);
}

void __stdio_register(FILE *f)
{
	__pthread_cancel_defer_enter();
	lock_list();
	f->next = stdio_files;
	f->list_closing = 0;
	stdio_files = f;
	unlock_list();
	__pthread_cancel_defer_leave();
}

/* A closing stream stays linked until traversal pins are dropped, so
 * a traversal can safely pin its successor before releasing it. No
 * list lock is held while obtaining a FILE lock or doing I/O. */
static void unlink_stream(FILE *f)
{
	FILE **link;
	for (;;) {
		int pins;
		lock_list();
		(void)atomic_compare(&f->list_closing, 0, 1);
		pins = f->list_pins;
		if (!pins) break;
		if (atomic_word(&f->lock_waiters))
			__plat_shared_word_wake(&f->lock_owner, 1);
		unlock_list();
		__plat_shared_word_wait(&f->list_pins, pins, 100000);
	}
	for (link = &stdio_files; *link; link = &(*link)->next) {
		if (*link == f) {
			*link = f->next;
			break;
		}
	}
	unlock_list();
}

static void unpin_stream(FILE *f)
{
	if (--f->list_pins == 0 && f->list_closing)
		__plat_shared_word_wake(&f->list_pins, 1);
}

static FILE *pin_next(FILE *previous, int terminating)
{
	FILE *next;
	if (terminating) {
		/* If a sibling owns the list, termination still proceeds. A
		 * retained pin needs no cleanup when the process is dying. */
		if (!try_list_lock()) return NULL;
	} else {
		lock_list();
	}
	next = previous ? previous->next : stdio_files;
	while (next && next->list_closing) next = next->next;
	if (next) next->list_pins++;
	if (previous) unpin_stream(previous);
	unlock_list();
	return next;
}

static void unpin_on_cancel(void *stream)
{
	lock_list();
	unpin_stream(stream);
	unlock_list();
}

static int flush_exiting_stream(FILE *f)
{
	int result = 0;
	/* A fatal signal can interrupt another thread's stream operation.
	 * Waiting for that owner would hang a process already exiting. */
	if (atomic_word(&f->lock_owner) == 0 &&
	    ftrylockfile(f) == 0) {
		result = __fflush_locked(f);
		funlockfile(f);
	}
	return result;
}

static void wait_stream_unlock(FILE *f, int closing_can_wake)
{
	int owner;
	(void)atomic_add(&f->lock_waiters, 1);
	owner = atomic_word(&f->lock_owner);
	if (owner && (!closing_can_wake ||
	    !atomic_word(&f->list_closing)))
		__plat_shared_word_wait(&f->lock_owner, owner, 100000);
	(void)atomic_add(&f->lock_waiters, -1);
}

/* A closer may already own this FILE through an explicit flockfile().
 * Let it proceed with close when it marks the stream unavailable rather
 * than keeping its pinned traversal blocked on the same owner. */
static int flush_pinned_stream(FILE *f)
{
	int result;
	for (;;) {
		if (atomic_word(&f->list_closing)) return 0;
		if (!ftrylockfile(f)) break;
		wait_stream_unlock(f, 1);
	}
	STDIO_CLEANUP_PUSH(__stdio_unlock, f);
	__pthread_cancel_defer_leave();
	result = __fflush_locked(f);
	__pthread_cancel_defer_enter();
	STDIO_CLEANUP_POP(1);
	return result;
}

int __stdio_flush_all(int include_stdin)
{
	FILE *f;
	int result = 0;
	if (include_stdin && flush_stream(stdin) < 0) result = EOF;
	if (flush_stream(stdout) < 0) result = EOF;
	if (flush_stream(stderr) < 0) result = EOF;

	__pthread_cancel_defer_enter();
	for (f = pin_next(NULL, 0); f; f = pin_next(f, 0)) {
		STDIO_CLEANUP_PUSH(unpin_on_cancel, f);
		if (flush_pinned_stream(f) < 0) result = EOF;
		STDIO_CLEANUP_POP(0);
	}
	__pthread_cancel_defer_leave();
	return result;
}

/* Hold only the list lock across the clone so the copied links and
 * traversal counts are coherent. A child has no sibling walkers or
 * stream owners, and its kernel thread ID may differ from the parent. */
void __stdio_fork_prepare(void)
{
	__pthread_cancel_defer_enter();
	lock_list();
}

void __stdio_fork_parent(void)
{
	unlock_list();
	__pthread_cancel_defer_leave();
}

static void reset_stream_owner(FILE *f, int parent_tid, int child_tid)
{
	f->lock_waiters = 0;
	if (f->lock_owner == parent_tid) f->lock_owner = child_tid;
	else {
		f->lock_owner = 0;
		f->lock_depth = 0;
	}
}

void __stdio_fork_child(int parent_tid)
{
	FILE *f;
	int child_tid = gettid();
	stdio_list_lock = 0;
	for (f = stdio_files; f; f = f->next) {
		f->list_pins = 0;
		f->list_closing = 0;
		reset_stream_owner(f, parent_tid, child_tid);
	}
	reset_stream_owner(stdin, parent_tid, child_tid);
	reset_stream_owner(stdout, parent_tid, child_tid);
	reset_stream_owner(stderr, parent_tid, child_tid);
}

/* fopen's mode string turned into open()'s flags.  "b" is accepted and
 * ignored (everything here is binary already); "x" (C11) maps to O_EXCL. */
int __fmodeflags(const char *mode)
{
	int flags;
	switch (mode[0]) {
	case 'r': flags = O_RDONLY; break;
	case 'w': flags = O_WRONLY | O_CREAT | O_TRUNC; break;
	case 'a': flags = O_WRONLY | O_CREAT | O_APPEND; break;
	default: errno = EINVAL; return -1;
	}
	mode++;
	for (; *mode; mode++) {
		switch (*mode) {
		case '+': flags = (flags & ~O_ACCMODE) | O_RDWR; break;
		case 'x': flags |= O_EXCL; break;
		case 'b': case 't': break;
		case 'e': flags |= O_CLOEXEC; break;
		default: break;
		}
	}
	return flags;
}

withtok(file_stream_open)
FILE *__file_new(int fd, int flags) // NOLINT(bugprone-easily-swappable-parameters) -- positional C interface; parameter names distinguish semantic roles
{
	/* __malloc(), not malloc(): file_stream_open is implemented_by
	 * internal_heap_allocated (see stdio_impl.h), matching
	 * src/dirent/opendir.c's alloc_dir()/__malloc() exactly. __malloc()
	 * does not set errno itself (src/malloc/crt_alloc.c), unlike malloc(),
	 * so that is done here instead to preserve fopen()/fdopen()'s existing
	 * ENOMEM-on-failure contract. */
	FILE *f = __malloc(sizeof *f); // NOLINT(cert-fio38-c,misc-non-copyable-objects) -- the stdio implementation allocates its private FILE representation; it does not copy one
	if (!f) { errno = ENOMEM; return 0; }
	memset(f, 0, sizeof *f); // NOLINT(cert-fio38-c,misc-non-copyable-objects) -- initializes new private FILE storage before it becomes a stream; no live FILE is copied
	f->fd = fd;
	f->pid = -1;
	switch (flags & O_ACCMODE) { // NOLINT(bugprone-switch-missing-default-case) -- parsed stdio modes produce only the three valid access-mode encodings
	case O_RDONLY: f->readable = 1; break;
	case O_WRONLY: f->writable = 1; break;
	case O_RDWR: f->readable = f->writable = 1; break;
	}
	f->bufmode = isatty(fd) ? _IOLBF : _IOFBF;
	__stdio_register(f);
	return f;
}

static void free_stream_buffers(FILE *f)
{
	/* buf/mem_buf are separate heap_allocated buffers, not the FILE
	 * struct itself; releasing f's own file_stream_open token is each
	 * caller's own following __free(f) call (see stdio_impl.h). */
	if (f->buf && !f->user_buf) free(f->buf);
	if (f->is_mem && f->mem_owned && f->mem_buf) free(f->mem_buf);
}

void __file_free(FILE *f)
{
	unlink_stream(f);
	free_stream_buffers(f);
}

withtok(file_stream_open)
FILE *fopen(const char *__restrict path withtok(null_terminated),
	const char *__restrict mode withtok(null_terminated)) // NOLINT(bugprone-easily-swappable-parameters) -- positional C interface; parameter names distinguish semantic roles
{
	int flags = __fmodeflags(mode);
	int fd;
	FILE *f;
	if (flags < 0) return 0;
	fd = open(path, flags, 0666);
	if (fd < 0) return 0;
	f = __file_new(fd, flags);
	if (!f) { int e = errno; (void)close(fd); errno = e; return 0; }
	return f;
}

withtok(file_stream_open)
FILE *fdopen(int fd, const char *mode)
{
	int flags = __fmodeflags(mode);
	struct __fd *desc = __fd_get(fd);
	FILE *f;
	if (flags < 0) return 0;
	if (!desc) return 0;
	if ((flags & O_APPEND) && (flags & O_ACCMODE) != O_RDONLY) {
		/* fdopen(...,"a") establishes append mode even if the fd was
		 * opened without O_APPEND; seed the position from the current end
		 * so ftello() includes buffered output. Done on the raw fd,
		 * before __file_new() wraps it, rather than via fseek() on the
		 * freshly made f as before: a brand-new FILE* has no buffered
		 * state to flush or re-derive position from, so the two are
		 * equivalent here, and this way a seek failure never has to
		 * unwind a live file_stream_open. */
		desc->flags |= O_APPEND;
		if (lseek(fd, 0, SEEK_END) < 0) return 0;
	}
	f = __file_new(fd, flags);
	if (!f) return 0;
	return f;
}

static FILE *reopen_stream(const char *path, const char *mode, FILE *f, int *discard)
{
	int flags = __fmodeflags(mode);
	int fd, oldfd;

	if (flags < 0) return 0;
	(void)__fflush_locked(f);
	oldfd = f->fd;

	if (path) {
		if (f->is_mem) {
			if (f->mem_dynamic && f->mem_buf) free(f->mem_buf);
			f->is_mem = 0; f->mem_buf = 0; f->mem_size = f->mem_len = f->mem_pos = 0;
		} else if (oldfd >= 0) {
			(void)close(oldfd);
		}
		fd = open(path, flags, 0666);
		if (fd < 0) { *discard = 1; return 0; }
		f->fd = fd;
	} else {
		/* Reopening the same file with a new mode: just re-derive flags.
		 * f->fd already is oldfd, so there is nothing to reassign. */
		if (oldfd < 0) { *discard = 1; return 0; }
	}

	f->readable = f->writable = 0;
	switch (flags & O_ACCMODE) { // NOLINT(bugprone-switch-missing-default-case) -- parsed stdio modes produce only the three valid access-mode encodings
	case O_RDONLY: f->readable = 1; break;
	case O_WRONLY: f->writable = 1; break;
	case O_RDWR: f->readable = f->writable = 1; break;
	}
	f->eof = f->err = 0;
	f->rpos = f->rend = f->wpos = 0;
	f->nunget = 0;
	f->wide = 0;
	memset(&f->wst_in, 0, sizeof f->wst_in);
	memset(&f->wst_out, 0, sizeof f->wst_out);
	f->wunget = 0;
	f->nwunget = 0;
	/* O_APPEND enforces append writes even when this best-effort positioning
	 * cannot seek (for example, on a pipe).  Such streams remain valid. */
	if (flags & O_APPEND)
		(void)fseek(f, 0, SEEK_END); // NOLINT(cert-err33-c) -- O_APPEND, not the current offset, guarantees append semantics
	return f;
}

FILE *freopen(const char *__restrict path, const char *__restrict mode, FILE *__restrict f) // NOLINT(bugprone-easily-swappable-parameters) -- positional C interface; parameter names distinguish semantic roles
{
	FILE *result;
	int discard = 0;
	__pthread_cancel_defer_enter();
	flockfile(f);
	STDIO_CLEANUP_PUSH(__stdio_unlock, f);
	result = reopen_stream(path, mode, f, &discard);
	STDIO_CLEANUP_POP(1);
	if (discard && !f->no_close) {
		__file_free(f);
		__free(f);
	}
	__pthread_cancel_defer_leave();
	return result;
}

int fclose(FILE *f consume(file_stream_open))
{
	int r;
	__pthread_cancel_defer_enter();
	if (!f->no_close) unlink_stream(f);
	flockfile(f);
	STDIO_CLEANUP_PUSH(__stdio_unlock, f);
	r = __fflush_locked(f) < 0 ? EOF : 0;
	if (!f->is_mem && !f->no_close && f->fd >= 0) {
		if (close(f->fd) < 0) r = EOF;
	}
	STDIO_CLEANUP_POP(0);
	if (f->no_close) {
		/* stdin/stdout/stderr are never freed; just reset them.
		 *
		 * This path is a known, accepted spicule.AllocationLifetime
		 * finding ("consume function exits without releasing its
		 * argument"), not a real leak: f is one of the three static
		 * FILE objects below, never dynamic storage, so there is
		 * nothing to free.  AllocationLifetimeChecker has no
		 * per-function knowledge of which callers pass a static
		 * instance -- unlike DIR*, which has no such static-instance
		 * exception -- and the project's own consume-obligation
		 * design (see tools/lint-ownership-fixtures/... and
		 * tools/lint-allocation-lifetime-fixtures/bad-contract.c's
		 * broken_destroy) intentionally requires every consume(...)
		 * parameter to be discharged through a further matching
		 * release call on every path, with no header-level escape
		 * hatch for "this specific value is not really owned". Fixing
		 * this without a bespoke per-call exemption in checker C++
		 * (out of scope here) is not possible; consume(file_stream_open)
		 * is kept on fclose() regardless because leaving it off would
		 * make AllocationLifetimeChecker treat every real
		 * fopen()/fclose() pairing across the tree as a leak instead. */
		f->rpos = f->rend = f->wpos = 0;
		f->nunget = 0;
		funlockfile(f);
		__pthread_cancel_defer_leave();
		return r;
	}
	funlockfile(f);
	free_stream_buffers(f);
	__free(f);
	__pthread_cancel_defer_leave();
	return r;
}

static int fileno_unlocked(FILE *f)
{
	if (f->is_mem || f->fd < 0) { errno = EBADF; return -1; }
	return f->fd;
}

int fileno(FILE *f)
{
	STDIO_LOCKED_RETURN(int, f, fileno_unlocked(f));
}

int feof(FILE *f) { STDIO_LOCKED_RETURN(int, f, f->eof != 0); }
int ferror(FILE *f) { STDIO_LOCKED_RETURN(int, f, f->err != 0); }
void clearerr(FILE *f)
{
	STDIO_LOCKED_BEGIN(f);
	f->eof = f->err = 0;
	STDIO_LOCKED_END();
}

static int try_stream_lock(FILE *f, int tid)
{
	int owner = atomic_word(&f->lock_owner);
	if (owner == tid) {
		f->lock_depth++;
		return 0;
	}
	if (owner || atomic_compare(&f->lock_owner, 0, tid) != 0)
		return 1;
	f->lock_depth = 1;
	return 0;
}

void flockfile(FILE *f)
{
	int tid = gettid();
	while (try_stream_lock(f, tid)) wait_stream_unlock(f, 0);
}

int ftrylockfile(FILE *f)
{
	return try_stream_lock(f, gettid());
}

void funlockfile(FILE *f)
{
	if (--f->lock_depth == 0) {
		(void)atomic_compare(&f->lock_owner, gettid(), 0);
		if (atomic_word(&f->lock_waiters))
			__plat_shared_word_wake(&f->lock_owner, 0);
	}
}

void __stdio_unlock(void *stream)
{
	funlockfile(stream);
}

/* exit() calls this to flush and close everything still open.
 *
 * The re-entrancy guard closes a measured infinite recursion: a flush
 * hitting a broken pipe raises SIGPIPE, whose default terminate action
 * calls back into __stdio_exit() (also reached via the vectored exception
 * handler in src/signal/signal.c), which re-flushes the same undrained
 * stream. On a closed pipe this consumed the stack (EXCEPTION_STACK_OVERFLOW)
 * and clobbered the encoded SIGPIPE exit status, so a crashed process
 * reported exit code 0 instead of 13. The guard covers the whole function,
 * not per-FILE, since a second entry has nothing new to flush that the
 * first isn't already inside of; this deliberately leaves later streams
 * unflushed on that path, which is still closer to POSIX than the crash. */
static int exiting;

void __stdio_exit(void)
{

	if (atomic_compare(&exiting, 0, 1)) return;
	(void)__stdio_flush_all(0);
	/* Buffers are not freed and fds not closed: the process is about to
	 * end and NtTerminateProcess reclaims everything at once. Flushing
	 * is the only observable effect that matters. */

	/* Deliberately NOT cleared.  There is no "after" for this function:
	 * every caller is on its way to __exit_internal().  Clearing it would only
	 * re-arm the recursion for a second fatal signal arriving during the
	 * same shutdown. */
}

/* SIGABRT can interrupt a thread holding a stream or list lock.
 * Preserve the usual flush when locks are available. */
void __stdio_abort(void)
{
	FILE *f;
	if (atomic_compare(&exiting, 0, 1)) return;
	(void)flush_exiting_stream(stdout);
	(void)flush_exiting_stream(stderr);
	for (f = pin_next(NULL, 1); f; f = pin_next(f, 1))
		(void)flush_exiting_stream(f);
}

// NOLINTEND(misc-include-cleaner)
