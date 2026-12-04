/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin implementation of src/internal/plat_thread.h.
 *
 * Synchronization objects are src/internal/darwin/sync.h's {word, max,
 * kind}, mapped privately (or MAP_SHARED from a /tmp file for the named
 * ones) exactly as the Linux backend maps its futex objects, and waited on
 * with __ulock_wait2(). A sync object is always page-aligned; a boxed
 * child pid is not, which is how __plat_wait_one() tells them apart (as
 * on Linux).
 *
 * Threads are Mach threads made with thread_create()/thread_create_
 * running() and never touch libsystem_pthread (see darwin/tlv.c for why
 * they cannot). A thread handle is a page-aligned control block that
 * begins with an event: the thread sets it as it exits, so pthread_join's
 * __plat_wait_one(handle) is an ordinary event wait, the role wait4() on
 * a cloned child plays on Linux. The thread's stack mapping also holds its
 * TSD array, the per-thread pointer array libsystem_kernel reads its
 * errno pointer, MIG reply port and thread port from (darwin/tsd.h).
 *
 * A thread ends with thread_terminate() on itself, still standing on that
 * mapping, so the mapping is released by someone else once the kernel
 * reports the thread gone (thread_info() on its port fails): the joiner,
 * in __plat_thread_close(), or -- for a detached thread, which nobody
 * joins -- the next spawn or close, which reaps a list of such exited
 * threads. (__bsdthread_terminate(), which would have the kernel unmap the
 * stack itself, refuses threads libpthread did not create: measured, it
 * fails and returns.)
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <string.h>
#include "libc.h"
#include "plat_thread.h"
#include "plat_time.h"
#include "plat_signal.h"
#include "unsafe_pointer.h"
#include "darwin/kern.h"
#include "darwin/abi.h"
#include "darwin/sync.h"
#include "darwin/tsd.h"
#include "darwin/tlv.h"

#define DEFAULT_STACK_BYTES ((size_t)1 << 20)

#define UL_COMPARE_AND_WAIT 1u
#define UL_COMPARE_AND_WAIT_SHARED 3u
#define ULF_WAKE_ALL 0x00000100u
#define ULF_NO_ERRNO 0x01000000u

#define DW_THREAD_BASIC_INFO 3
#define DW_THREAD_BASIC_INFO_COUNT 10u
#define DW_MACH_PORT_RIGHT_RECEIVE 1
#define DW_VM_REGION_BASIC_INFO_64 9
#define DW_VM_REGION_BASIC_INFO_COUNT_64 9u

#if defined(__aarch64__)
#define DW_THREAD_STATE_FLAVOR 6 /* ARM_THREAD_STATE64 */
struct dw_thread_state {
	uint64_t x[29];
	uint64_t fp, lr, sp, pc;
	uint32_t cpsr, flags;
};
#elif defined(__x86_64__)
#define DW_THREAD_STATE_FLAVOR 4 /* x86_THREAD_STATE64 */
struct dw_thread_state {
	uint64_t rax, rbx, rcx, rdx, rdi, rsi, rbp, rsp;
	uint64_t r8, r9, r10, r11, r12, r13, r14, r15;
	uint64_t rip, rflags, cs, fs, gs;
};
#else
#error "darwin plat_thread.c: unsupported architecture"
#endif
#define DW_THREAD_STATE_COUNT ((unsigned)(sizeof(struct dw_thread_state) / sizeof(unsigned)))

/* The per-thread area at the low end of a spawned thread's stack mapping. */
struct thread_area {
	void *tsd[DW_TSD_SLOTS];
	int err;
	int posix_errno;
};

/* darwin_thread.state for a spawned thread; the main thread's block is
 * static and stays THREAD_MAIN. Whichever of the exiting thread and
 * __plat_thread_close() moves the state off THREAD_RUNNING first decides
 * who releases the block. */
enum { THREAD_MAIN, THREAD_RUNNING, THREAD_EXITING, THREAD_ORPHANED };

#define APC_SLOTS 8
#define APC_POLL_NS 20000000LL

struct darwin_apc {
	__plat_apc_fn fn;
	void *arg1, *arg2;
};

struct darwin_thread {
	struct spicule_darwin_sync done; /* first: the handle is waited on as an event */
	__dw_mach_port_t port;
	int state;
	struct darwin_thread *next_zombie;
	int apc_lock;
	int apc_wake_ready;
	unsigned apc_count;
	struct darwin_apc apcs[APC_SLOTS];
	unsigned char *map;
	size_t map_size;
	__plat_thread_entry_t entry;
	void *arg;
};

static __thread struct darwin_thread *self_thread;

static void reap_zombies(void);
static struct darwin_thread main_thread;
static uintptr_t main_stack_base;
static size_t main_stack_size;

static int word_wait(int *word, int expected, long long timeout_ns, unsigned operation)
{
	int r = __k_ulock_wait2(operation | ULF_NO_ERRNO, word,
	                        (uint64_t)(unsigned)expected,
	                        timeout_ns < 0 ? 0 : (uint64_t)(timeout_ns ? timeout_ns : 1), 0);
	if (r >= 0) return 0;
	return -__darwin_errno_from(-r);
}

static void word_wake(int *word, int all, unsigned operation)
{
	__k_ulock_wake(operation | ULF_NO_ERRNO | (all ? ULF_WAKE_ALL : 0), word, 0);
}

void __plat_shared_word_wait(volatile int *word, int expected, long long ticks)
{
	int result = word_wait((int *)word, expected, ticks * 100, UL_COMPARE_AND_WAIT_SHARED);
	if (result == -EFAULT || result == -EINVAL)
		word_wait((int *)word, expected, ticks * 100, UL_COMPARE_AND_WAIT);
}

void __plat_shared_word_wake(volatile int *word, int all)
{
	word_wake((int *)word, all, UL_COMPARE_AND_WAIT_SHARED);
	word_wake((int *)word, all, UL_COMPARE_AND_WAIT);
}

static unsigned sync_operation(const struct spicule_darwin_sync *obj)
{
	return __atomic_load_n(&obj->shared, __ATOMIC_RELAXED)
		? UL_COMPARE_AND_WAIT_SHARED : UL_COMPARE_AND_WAIT;
}

static int alloc_sync(struct spicule_darwin_sync **out) __attribute__((nonnull(1)));
static int alloc_sync(struct spicule_darwin_sync **out)
{
	void *p = __k_mmap(0, sizeof(struct spicule_darwin_sync), DW_PROT_READ | DW_PROT_WRITE,
	                   DW_MAP_PRIVATE | DW_MAP_ANON, -1, 0);
	if (p == DW_MAP_FAILED) return __darwin_fail();
	*out = unsafe_assume_valid_pointer((struct spicule_darwin_sync *)p);
	return 0;
}

int __plat_event_create(__plat_handle_t *out)
{
	struct spicule_darwin_sync *obj;
	if (alloc_sync(&obj)) return -1;
	obj->word = 0;
	obj->max = 0;
	obj->kind = SPICULE_DW_SYNC_EVENT;
	*out = (__plat_handle_t)obj;
	return 0;
}

int __plat_event_set(__plat_handle_t h)
{
	struct spicule_darwin_sync *obj = (struct spicule_darwin_sync *)h;
	__atomic_store_n(&obj->word, 1, __ATOMIC_RELEASE);
	word_wake(&obj->word, 1, sync_operation(obj));
	return 0;
}

int __plat_semaphore_create(long initial, long maximum, int inheritable,
                            __plat_handle_t *out)
{
	struct spicule_darwin_sync *obj;
	(void)inheritable;
	if (alloc_sync(&obj)) return -1;
	obj->word = (int)initial;
	obj->max = (int)maximum;
	obj->kind = SPICULE_DW_SYNC_SEMAPHORE;
	*out = (__plat_handle_t)obj;
	return 0;
}

int __plat_semaphore_post(__plat_handle_t h)
{
	struct spicule_darwin_sync *obj = (struct spicule_darwin_sync *)h;
	int cur = __atomic_load_n(&obj->word, __ATOMIC_RELAXED);
	for (;;) {
		if (cur >= obj->max) {
			errno = EOVERFLOW;
			return -1;
		}
		if (__atomic_compare_exchange_n(&obj->word, &cur, cur + 1, 1,
		                                __ATOMIC_RELEASE, __ATOMIC_RELAXED))
			break;
	}
	word_wake(&obj->word, 0, sync_operation(obj));
	return 0;
}

int __plat_semaphore_getvalue(__plat_handle_t h, int *value)
{
	struct spicule_darwin_sync *obj = (struct spicule_darwin_sync *)h;
	*value = __atomic_load_n(&obj->word, __ATOMIC_ACQUIRE);
	return 0;
}

static int handle_is_pid(__plat_handle_t h)
{
	return ((uintptr_t)h & 4095u) != 0;
}

/* Take the object if it is available: an event that is set, or a
 * semaphore with a count to decrement. */
static int sync_try(struct spicule_darwin_sync *obj) __attribute__((nonnull(1)));
static int sync_try(struct spicule_darwin_sync *obj)
{
	int cur;
	if (obj->kind == SPICULE_DW_SYNC_EVENT)
		return __atomic_load_n(&obj->word, __ATOMIC_ACQUIRE) != 0;
	cur = __atomic_load_n(&obj->word, __ATOMIC_ACQUIRE);
	while (cur > 0) {
		if (__atomic_compare_exchange_n(&obj->word, &cur, cur - 1, 1,
		                                __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
			return 1;
	}
	return 0;
}

static long long realtime_ns(void)
{
	uint64_t abs_time, cont;
	struct dw_timespec ts = {0, 0};
	__k_mach_get_times(&abs_time, &cont, &ts);
	return ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static long long monotonic_ns(void)
{
	long long count, frequency;
	/* Darwin's performance counter is already expressed in nanoseconds. */
	__plat_perfcounter_get(&count, &frequency);
	return count;
}

static long long wait_deadline_ns(long long relative_ticks)
{
	long long now = monotonic_ns();
	long long duration;
	/* A far-future timeout may exceed the nanosecond range. */
	if (relative_ticks > LLONG_MAX / 100 || relative_ticks < -(LLONG_MAX / 100))
		return LLONG_MAX;
	if (relative_ticks < 0) relative_ticks = -relative_ticks;
	duration = relative_ticks * 100;
	return now > LLONG_MAX - duration ? LLONG_MAX : now + duration;
}

int __plat_wait_one(__plat_handle_t h, int alertable, int has_timeout,
                    long long relative_ticks)
{
	struct spicule_darwin_sync *obj;
	long long deadline = 0;
	if (handle_is_pid(h))
		return __darwin_process_wait_handle(h) < 0 ? __PLAT_WAIT_ERROR : __PLAT_WAIT_OK;
	obj = (struct spicule_darwin_sync *)h;
	if (has_timeout)
		deadline = wait_deadline_ns(relative_ticks);
	for (;;) {
		long long left = -1;
		int r;
		if (alertable && __darwin_run_apcs()) return __PLAT_WAIT_INTR;
		if (sync_try(obj)) return __PLAT_WAIT_OK;
		if (has_timeout) {
			left = deadline - monotonic_ns();
			if (left <= 0) return __PLAT_WAIT_TIMEOUT;
		}
		/* An alertable wait blocks in bounded slices: an APC's wake
		 * signal that lands between the queue check above and the
		 * ulock wait would otherwise be lost. */
		if (alertable && (left < 0 || left > APC_POLL_NS)) left = APC_POLL_NS;
		r = word_wait(&obj->word, 0, left, sync_operation(obj));
		if (r == 0 || r == -EINTR || r == -ETIMEDOUT) continue;
		errno = -r;
		return __PLAT_WAIT_ERROR;
	}
}

static void thread_main(struct darwin_thread *t) __attribute__((nonnull(1), noreturn));
static void thread_main(struct darwin_thread *t)
{
	struct thread_area *area = unsafe_assume_valid_pointer((struct thread_area *)t->map);
	__k_thread_set_tsd_base(area->tsd);
	if (__darwin_tsd_self() != area->tsd) {
		static const char message[] = "spicule: thread TSD setup failed\n";
		__k_write(2, message, sizeof message - 1);
		__k_exit(111);
		__builtin_trap();
	}
	self_thread = t;
	__atomic_store_n(&t->apc_wake_ready, 1, __ATOMIC_RELEASE);
	t->entry(t->arg);
	__plat_thread_terminate_self();
}

static int set_start_state(__dw_mach_port_t port, struct darwin_thread *t, int create)
	__attribute__((nonnull(2)));
static int set_start_state(__dw_mach_port_t port, struct darwin_thread *t, int create)
{
	struct dw_thread_state st;
	uintptr_t top = (uintptr_t)t->map + t->map_size;
	__dw_kern_return_t kr;
	memset(&st, 0, sizeof st);
#if defined(__aarch64__)
	st.pc = (uint64_t)(uintptr_t)thread_main;
	st.sp = (uint64_t)(top & ~(uintptr_t)15);
	st.x[0] = (uint64_t)(uintptr_t)t;
#else
	st.rip = (uint64_t)(uintptr_t)thread_main;
	st.rsp = (uint64_t)((top & ~(uintptr_t)15) - 8);
	st.rdi = (uint64_t)(uintptr_t)t;
#endif
	if (create)
		kr = __k_thread_create_running(mach_task_self_, DW_THREAD_STATE_FLAVOR,
		                               (unsigned *)&st, DW_THREAD_STATE_COUNT, &t->port);
	else
		kr = __k_thread_set_state(port, DW_THREAD_STATE_FLAVOR,
		                          (unsigned *)&st, DW_THREAD_STATE_COUNT);
	return kr == 0 ? 0 : -1;
}

int __plat_thread_spawn(__plat_thread_entry_t entry, void *arg,
                        size_t stack_size, int create_suspended,
                        __plat_handle_t *out)
{
	struct darwin_thread *t;
	struct thread_area *area;
	size_t sz = stack_size ? stack_size : DEFAULT_STACK_BYTES;
	void *p;

	reap_zombies();
	if (sz < 65536) sz = 65536;
	/* Keep the aligned stack's full requested size above the TSD area. */
	if (sz > SIZE_MAX - sizeof(*area) - 15) {
		errno = EAGAIN;
		return -1;
	}
	sz = (sz + sizeof(*area) + 15) & ~(size_t)15;
	p = __k_mmap(0, sizeof *t, DW_PROT_READ | DW_PROT_WRITE, DW_MAP_PRIVATE | DW_MAP_ANON, -1, 0);
	if (p == DW_MAP_FAILED) return __darwin_fail();
	t = unsafe_assume_valid_pointer((struct darwin_thread *)p);
	p = __k_mmap(0, sz, DW_PROT_READ | DW_PROT_WRITE, DW_MAP_PRIVATE | DW_MAP_ANON, -1, 0);
	if (p == DW_MAP_FAILED) {
		int e = __darwin_errno();
		__k_munmap(t, sizeof *t);
		errno = e;
		return -1;
	}
	t->map = unsafe_assume_valid_pointer((unsigned char *)p);
	t->map_size = sz;
	t->done.kind = SPICULE_DW_SYNC_EVENT;
	t->state = THREAD_RUNNING;
	t->entry = entry;
	t->arg = arg;
	area = (struct thread_area *)t->map;
	area->tsd[DW_TSD_SLOT_SELF] = area->tsd;
	area->tsd[DW_TSD_SLOT_ERRNO] = &area->err;
	area->tsd[DW_TSD_SLOT_POSIX_ERRNO] = &area->posix_errno;

	if (create_suspended) {
		if (__k_thread_create(mach_task_self_, &t->port) != 0 ||
		    set_start_state(t->port, t, 0) < 0) {
			if (t->port) {
				__k_thread_terminate(t->port);
				__k_mach_port_deallocate(mach_task_self_, t->port);
			}
			goto fail;
		}
	} else if (set_start_state(0, t, 1) < 0) {
		goto fail;
	}
	*out = (__plat_handle_t)t;
	return 0;
fail:
	__k_munmap(t->map, t->map_size);
	__k_munmap(t, sizeof *t);
	errno = EAGAIN;
	return -1;
}

void __plat_thread_tls_fixup(void)
{
}

void __plat_thread_tls_release(void)
{
}

static void find_main_stack(uintptr_t anchor)
{
	/* The kernel creates the initial stack outside our allocator. */
	uint64_t address = anchor, length = 0;
	int info[DW_VM_REGION_BASIC_INFO_COUNT_64];
	unsigned count = DW_VM_REGION_BASIC_INFO_COUNT_64;
	__dw_mach_port_t object = 0;
	if (__k_mach_vm_region(mach_task_self_, &address, &length,
	                       DW_VM_REGION_BASIC_INFO_64, info, &count, &object) != 0)
		return;
	if (object) __k_mach_port_deallocate(mach_task_self_, object);
	if (address > anchor || anchor - address >= length) return;
	main_stack_base = (uintptr_t)address;
	main_stack_size = (size_t)length;
}

static struct darwin_thread *current_thread(void)
{
	struct darwin_thread *t = self_thread;
	if (t) return t;
	main_thread.done.kind = SPICULE_DW_SYNC_EVENT;
	main_thread.port = __k_mach_thread_self();
	find_main_stack((uintptr_t)&t);
	__atomic_store_n(&main_thread.apc_wake_ready, 1, __ATOMIC_RELEASE);
	self_thread = &main_thread;
	return &main_thread;
}

__plat_handle_t __plat_thread_duplicate_self(void)
{
	return (__plat_handle_t)current_thread();
}

__plat_handle_t __plat_thread_current_pseudo(void)
{
	return (__plat_handle_t)current_thread();
}

int __darwin_current_thread_cpu_ticks(long long *kernel, long long *user)
{
	/* THREAD_BASIC_INFO's time_value_t pairs are the first four
	 * integers, in user/system order. Obtain the current port
	 * without relying on an initialized pthread control block. */
	enum { USER_SECONDS, USER_MICROSECONDS, SYSTEM_SECONDS, SYSTEM_MICROSECONDS };
	int info[DW_THREAD_BASIC_INFO_COUNT] = {0};
	unsigned count = DW_THREAD_BASIC_INFO_COUNT;
	__dw_mach_port_t port = __k_mach_thread_self();
	__dw_kern_return_t status;

	if (!port) { errno = ESRCH; return -1; }
	status = __k_thread_info(port, DW_THREAD_BASIC_INFO, info, &count);
	__k_mach_port_deallocate(mach_task_self_, port);
	if (status != 0) { errno = ESRCH; return -1; }
	if (count != DW_THREAD_BASIC_INFO_COUNT || info[USER_SECONDS] < 0 ||
	    info[SYSTEM_SECONDS] < 0 || (unsigned)info[USER_MICROSECONDS] >= 1000000U ||
	    (unsigned)info[SYSTEM_MICROSECONDS] >= 1000000U) {
		errno = EOVERFLOW;
		return -1;
	}
	*user = (long long)info[USER_SECONDS] * __TICKS_PER_SEC +
	        (long long)info[USER_MICROSECONDS] * 10;
	*kernel = (long long)info[SYSTEM_SECONDS] * __TICKS_PER_SEC +
	          (long long)info[SYSTEM_MICROSECONDS] * 10;
	return 0;
}

/* Called in a forked child: the parent's thread ports mean nothing here. */
void __darwin_thread_reset_after_fork(void)
{
	/* The cached MIG reply port is the parent's; <mach/mig_errors.h>'s
	 * mig_dealloc_reply_port() drops it so the next MIG call allocates a
	 * fresh one (measured: without this every MIG call in the child
	 * fails with MACH_SEND_INVALID_REPLY). */
	__k_mig_dealloc_reply_port(0);
	if (self_thread) self_thread->port = __k_mach_thread_self();
}

static int fast_lock_word;

void __plat_fast_lock(void) SPICULE_NO_THREAD_SAFETY_ANALYSIS;
void __plat_fast_lock(void)
{
	for (;;) {
		int c = 0;
		if (__atomic_compare_exchange_n(&fast_lock_word, &c, 1, 1,
		                                __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
			return;
		__k_swtch_pri(0);
	}
}

void __plat_fast_unlock(void) SPICULE_NO_THREAD_SAFETY_ANALYSIS;
void __plat_fast_unlock(void)
{
	__atomic_store_n(&fast_lock_word, 0, __ATOMIC_RELEASE);
}

static int fd_handle_ready(__plat_handle_t h)
{
	struct dw_pollfd pfd;
	pfd.fd = __darwin_unbox(h);
	pfd.events = DW_POLLIN;
	pfd.revents = 0;
	if (__k_poll(&pfd, 1, 0) <= 0) return 0;
	return (pfd.revents & DW_POLLIN) != 0;
}

int __plat_wait_any(__plat_handle_t *handles, unsigned count, int alertable,
                    int has_timeout, long long relative_ticks)
{
	long long deadline = 0;
	if (has_timeout)
		deadline = wait_deadline_ns(relative_ticks);
	for (;;) {
		unsigned i;
		if (alertable && __darwin_run_apcs()) return __PLAT_WAIT_INTR;
		for (i = 0; i < count; i++) {
			if (handle_is_pid(handles[i])) {
				if (fd_handle_ready(handles[i])) return __PLAT_WAIT_OK;
				continue;
			}
			if (sync_try((struct spicule_darwin_sync *)handles[i])) return __PLAT_WAIT_OK;
		}
		if (has_timeout && deadline - monotonic_ns() <= 0) return __PLAT_WAIT_TIMEOUT;
		__darwin_sleep_ns(1000000LL);
	}
}

static void named_path(const char *prefix, const char *name, char *buf, size_t bufsz)
	__attribute__((nonnull(1, 2, 3)));
static void named_path(const char *prefix, const char *name, char *buf, size_t bufsz)
{
	size_t i, j = 0;
	for (i = 0; prefix[i] && j < bufsz - 1; i++) buf[j++] = prefix[i];
	for (i = 0; name[i] && j < bufsz - 1; i++)
		buf[j++] = (name[i] == '\\' || name[i] == '/') ? '_' : name[i];
	buf[j] = 0;
}

/* Map a sync object kept in a /tmp file so other processes can open it. */
static int map_named(const char *prefix, const char *name, int flags, int mode,
                     struct spicule_darwin_sync **out) __attribute__((nonnull(1, 2, 5)));
static int map_named(const char *prefix, const char *name, int flags, int mode,
                     struct spicule_darwin_sync **out)
{
	char path[160];
	void *p;
	int fd;
	named_path(prefix, name, path, sizeof path);
	fd = __k_open(path, flags | DW_O_CLOEXEC, mode);
	if (fd < 0) return __darwin_fail();
	if (flags & DW_O_CREAT) __k_ftruncate(fd, sizeof(struct spicule_darwin_sync));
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
	return 0;
}

static const char sem_prefix[] = "/tmp/.spicule-sem.";
static const char mutant_prefix[] = "/tmp/.spicule-mutant.";

int __plat_named_semaphore_create(const char *name, long initial, long maximum,
                                  __plat_handle_t *out)
{
	struct spicule_darwin_sync *obj;
	if (map_named(sem_prefix, name, DW_O_RDWR | DW_O_CREAT | DW_O_EXCL, 0600, &obj) < 0)
		return -1;
	obj->word = (int)initial;
	obj->max = (int)maximum;
	obj->kind = SPICULE_DW_SYNC_SEMAPHORE;
	*out = (__plat_handle_t)obj;
	return 0;
}

int __plat_named_semaphore_open(const char *name, __plat_handle_t *out)
{
	struct spicule_darwin_sync *obj;
	if (map_named(sem_prefix, name, DW_O_RDWR, 0, &obj) < 0)
		return errno == ENOENT ? -2 : -1;
	*out = (__plat_handle_t)obj;
	return 0;
}

int __plat_named_semaphore_open_or_create(const char *name, long initial,
                                          long maximum, __plat_handle_t *out)
{
	if (__plat_named_semaphore_create(name, initial, maximum, out) == 0) return 0;
	return __plat_named_semaphore_open(name, out) == 0 ? 0 : -1;
}

/* Same race-free first-touch initialization as the Linux backend: the
 * creator claims `kind` with a CAS before writing the count, so a second
 * process can never observe a half-initialized object or reset a count
 * someone has already taken. */
int __plat_named_mutant_acquire(const char *name, __plat_handle_t *out)
{
	struct spicule_darwin_sync *obj;
	unsigned char expect = 0;
	if (map_named(mutant_prefix, name, DW_O_RDWR | DW_O_CREAT, 0600, &obj) < 0) return -1;
	if (__atomic_compare_exchange_n(&obj->kind, &expect, SPICULE_DW_SYNC_INITIALIZING,
	                                0, __ATOMIC_ACQUIRE, __ATOMIC_ACQUIRE)) {
		obj->max = 1;
		obj->word = 1;
		__atomic_store_n(&obj->kind, SPICULE_DW_SYNC_SEMAPHORE, __ATOMIC_RELEASE);
	} else {
		while (__atomic_load_n(&obj->kind, __ATOMIC_ACQUIRE) == SPICULE_DW_SYNC_INITIALIZING)
			__k_swtch_pri(0);
	}
	__plat_wait_one((__plat_handle_t)obj, 0, 0, 0);
	*out = (__plat_handle_t)obj;
	return 0;
}

void __plat_named_mutant_release(__plat_handle_t lock)
{
	__plat_semaphore_post(lock);
}

int __plat_sync_close(__plat_handle_t h)
{
	return __k_munmap(h, sizeof(struct spicule_darwin_sync)) < 0 ? __darwin_fail() : 0;
}

static int thread_gone(const struct darwin_thread *t) __attribute__((nonnull(1)));
static int thread_gone(const struct darwin_thread *t)
{
	int info[DW_THREAD_BASIC_INFO_COUNT];
	unsigned n = DW_THREAD_BASIC_INFO_COUNT;
	return __k_thread_info(t->port, DW_THREAD_BASIC_INFO, info, &n) != 0;
}

/* Release an exited thread's mapping, control block and the two port
 * references to it (the creator's, and the one thread_main() took). */
static void thread_free(struct darwin_thread *t) __attribute__((nonnull(1)));
static void thread_free(struct darwin_thread *t)
{
	__k_mach_port_deallocate(mach_task_self_, t->port);
	__k_mach_port_deallocate(mach_task_self_, t->port);
	__k_munmap(t->map, t->map_size);
	__k_munmap(t, sizeof *t);
}

/* Detached threads that have exited but may still be on their stacks. */
static struct darwin_thread *zombies;

static void reap_zombies(void)
{
	struct darwin_thread *list, *t, *keep = 0;
	list = __atomic_exchange_n(&zombies, (struct darwin_thread *)0, __ATOMIC_ACQ_REL);
	while (list) {
		t = list;
		list = t->next_zombie;
		if (thread_gone(t)) {
			thread_free(t);
		} else {
			t->next_zombie = keep;
			keep = t;
		}
	}
	while (keep) {
		t = keep;
		keep = t->next_zombie;
		t->next_zombie = __atomic_load_n(&zombies, __ATOMIC_ACQUIRE);
		while (!__atomic_compare_exchange_n(&zombies, &t->next_zombie, t, 1,
		                                    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
			;
	}
}

/* Whichever of this and the exiting thread moves the state off
 * THREAD_RUNNING first decides who releases the block: closing a running
 * thread (pthread_detach) hands that job to the thread itself; closing an
 * exited one (pthread_join) waits until the kernel has finished it. */
int __plat_thread_close(__plat_handle_t h)
{
	struct darwin_thread *t = (struct darwin_thread *)h;
	int expect = THREAD_RUNNING;
	reap_zombies();
	if (!t || t->state == THREAD_MAIN) return 0;
	if (__atomic_compare_exchange_n(&t->state, &expect, THREAD_ORPHANED, 0,
	                                __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
		return 0;
	while (!thread_gone(t)) __k_swtch_pri(0);
	thread_free(t);
	return 0;
}

/* A null handle is what __plat_process_fork() hands back as the child's
 * thread: on a POSIX kernel the forked child is already running. */
int __plat_thread_resume(__plat_handle_t h)
{
	struct darwin_thread *t = (struct darwin_thread *)h;
	if (!t) return 0;
	if (__k_thread_resume(t->port) != 0) { errno = ESRCH; return -1; }
	return 0;
}

int __plat_thread_suspend(__plat_handle_t h)
{
	struct darwin_thread *t = (struct darwin_thread *)h;
	if (!t) { errno = ESRCH; return -1; }
	if (__k_thread_suspend(t->port) != 0) { errno = ESRCH; return -1; }
	return 0;
}

/* NT runs a user APC inside the target thread's next alertable wait. Here
 * the APC is queued on the target's control block, and the target is sent
 * SIGEMT -- a Darwin signal with no spicule counterpart, caught by
 * plat_signal.c's trampoline and otherwise ignored -- purely so that a
 * blocking ulock wait or poll() it is in returns EINTR. Every alertable
 * wait drains the queue when it wakes and reports __PLAT_WAIT_INTR, the
 * equivalent of NT's STATUS_USER_APC. */
static void apc_lock(struct darwin_thread *t) __attribute__((nonnull(1)));
static void apc_lock(struct darwin_thread *t)
{
	int c = 0;
	while (!__atomic_compare_exchange_n(&t->apc_lock, &c, 1, 1, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
		c = 0;
		__k_swtch_pri(0);
	}
}

static void apc_unlock(struct darwin_thread *t) __attribute__((nonnull(1)));
static void apc_unlock(struct darwin_thread *t)
{
	__atomic_store_n(&t->apc_lock, 0, __ATOMIC_RELEASE);
}


int __plat_thread_tls_ready(void)
{
	return 1;
}

int __plat_thread_queue_apc(__plat_handle_t h, __plat_apc_fn fn, void *arg1, void *arg2)
{
	struct darwin_thread *t = (struct darwin_thread *)h;
	if (!t) { errno = ESRCH; return -1; }
	__darwin_install_apc_wake();
	apc_lock(t);
	if (t->apc_count == APC_SLOTS) {
		apc_unlock(t);
		errno = EAGAIN;
		return -1;
	}
	t->apcs[t->apc_count].fn = fn;
	t->apcs[t->apc_count].arg1 = arg1;
	t->apcs[t->apc_count].arg2 = arg2;
	t->apc_count++;
	apc_unlock(t);
	/* A new thread drains its queue at its first alertable wait.
	 * Until it installs TSD, the signal trampoline cannot use TLS. */
	if (!__atomic_load_n(&t->apc_wake_ready, __ATOMIC_ACQUIRE)) return 0;
	if (__k_pthread_kill(t->port, DW_SIGEMT) < 0) return __darwin_fail();
	return 0;
}

int __darwin_run_apcs(void)
{
	struct darwin_thread *t = self_thread;
	int ran = 0;
	if (!t || !__atomic_load_n(&t->apc_count, __ATOMIC_ACQUIRE)) return 0;
	for (;;) {
		struct darwin_apc a;
		unsigned i;
		apc_lock(t);
		if (!t->apc_count) {
			apc_unlock(t);
			return ran;
		}
		a = t->apcs[0];
		for (i = 1; i < t->apc_count; i++) t->apcs[i - 1] = t->apcs[i];
		t->apc_count--;
		apc_unlock(t);
		a.fn(a.arg1, a.arg2, 0);
		ran++;
	}
}

/* Called with the target suspended (pthread_cancel.c). Point it at
 * `target`, keeping its stack, and break it out of any interruptible
 * kernel wait so it gets there. */
int __plat_thread_redirect_ip(__plat_handle_t h, void *target)
{
	struct darwin_thread *t = (struct darwin_thread *)h;
	struct dw_thread_state st;
	unsigned n = DW_THREAD_STATE_COUNT;
	if (__k_thread_get_state(t->port, DW_THREAD_STATE_FLAVOR, (unsigned *)&st, &n) != 0) {
		errno = ESRCH;
		return -1;
	}
#if defined(__aarch64__)
	st.pc = (uint64_t)(uintptr_t)target;
	st.sp &= ~(uint64_t)15;
#else
	st.rip = (uint64_t)(uintptr_t)target;
#endif
	__k_thread_abort_safely(t->port);
	if (__k_thread_set_state(t->port, DW_THREAD_STATE_FLAVOR, (unsigned *)&st, n) != 0) {
		errno = ESRCH;
		return -1;
	}
	return 0;
}

int __plat_thread_stack_extent(__plat_handle_t h, void **base, size_t *size)
{
	struct darwin_thread *t = (struct darwin_thread *)h;
	if (!t) {
		errno = ESRCH;
		return -1;
	}
	if (t->state == THREAD_MAIN) {
		if (!main_stack_size) {
			errno = ESRCH;
			return -1;
		}
		*base = (void *)main_stack_base;
		*size = main_stack_size;
		return 0;
	}
	*base = t->map + sizeof(struct thread_area);
	*size = t->map_size - sizeof(struct thread_area);
	return 0;
}

static void terminate_thread_port(__dw_mach_port_t port) __attribute__((noreturn));
static void terminate_thread_port(__dw_mach_port_t port)
{
	for (;;) __k_thread_terminate(port);
}

/* The port named in the thread's own TSD is the reference thread_main()
 * took; it stays valid (as a dead name) until thread_free() drops it. */
_Noreturn void __plat_thread_terminate_self(void)
{
	struct darwin_thread *t = self_thread;
	__dw_mach_port_t self_port;
	int expect = THREAD_RUNNING;
	unsigned all = ~0u;
	/* Nothing may be delivered to a thread taking down its own
	 * thread-local block and TSD. */
	__k_pthread_sigmask(DW_SIG_SETMASK, &all, 0);
	__darwin_tlv_thread_exit();
	__darwin_emutls_thread_exit();
	if (!t || t->state == THREAD_MAIN)
		terminate_thread_port(__k_mach_thread_self());
	self_port = t->port;
	if (__atomic_compare_exchange_n(&t->state, &expect, THREAD_EXITING, 0,
	                                __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
		__plat_event_set((__plat_handle_t)&t->done);
	} else {
		t->next_zombie = __atomic_load_n(&zombies, __ATOMIC_ACQUIRE);
		while (!__atomic_compare_exchange_n(&zombies, &t->next_zombie, t, 1,
		                                    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
			;
	}
	terminate_thread_port(self_port);
}

/* The same diagnostic and outcome as the NT backend: the message on
 * standard error, then death by SIGABRT -- delivered by the kernel with
 * its default action, not raised through the library, since the thread
 * being cancelled may hold the library's own signal state. */
_Noreturn void __plat_cancel_unsafe_abort(const char *region)
{
	static const char prefix[] =
		"spicule: undefined behavior: asynchronous cancellation during ";
	static const char suffix[] = "\n";
	if (!region) region = "an async-cancel-unsafe operation";
	__k_write(2, prefix, sizeof prefix - 1);
	__k_write(2, region, strlen(region));
	__k_write(2, suffix, sizeof suffix - 1);
	__plat_sig_default_terminate(SIGABRT);
	for (;;) __k_exit(128 + DW_SIGABRT);
}

void __plat_thread_alertable_yield(void)
{
	__darwin_run_apcs();
	__k_swtch_pri(0);
}

long long __plat_query_system_time(void)
{
	return realtime_ns() / 100LL + 116444736000000000LL;
}

ssize_t __plat_thread_file_io(__plat_handle_t h, void *buf, size_t count,
                              off_t off, int write_op)
{
	int fd = __darwin_unbox(h);
	ssize_t r = write_op ? __k_pwrite(fd, buf, count, off) : __k_pread(fd, buf, count, off);
	return r < 0 ? __darwin_fail() : r;
}

// NOLINTEND(misc-include-cleaner)
