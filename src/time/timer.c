/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * POSIX per-process timers. One detached manager thread waits until the
 * nearest absolute deadline or until a timer operation signals its wake
 * event. That is deliberately one thread for the process, not one thread per
 * timer: timer_create() has a fixed, honest TIMER_MAX resource bound, and
 * fork() has only one background thread to forget and restart. Signal
 * delivery uses signal.c's process-pending queue, so the application
 * thread's mask -- not the manager thread's empty TLS mask -- decides when a
 * notification is consumed. A blocked timer signal therefore coalesces and
 * its missed interval expirations become timer_getoverrun()'s count.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <time.h>
#if defined(_WIN32) || defined(_SPICULE_NATIVE_BUILD)
#include <sys/time.h>
#include <unistd.h>
#include "plat_unistd.h"
#endif
#include <signal.h>
#include <pthread.h>
#include <stdlib.h>
#include <limits.h>
#include <string.h>
#include <errno.h>
#include "libc.h"
#include "plat_thread.h"
#include "plat_time.h"
#include "unsafe_pointer.h"

struct posix_timer {
	long long due;
	long long interval;
#ifdef _WIN32
	long long final_cpu_ticks;
#endif
	int active;
	clockid_t clock;
	clockid_t deadline_clock;
	int overrun;
#ifdef _WIN32
	int owner_exited;
#endif
	struct sigevent event;
	pthread_attr_t thread_attr;
};

struct timer_callback {
	void (*function)(union sigval);
	union sigval value;
};

struct timer_notification {
	struct timer_callback callback;
	pthread_attr_t attr;
};

static struct posix_timer timers[TIMER_MAX] SPICULE_GUARDED_BY(__spicule_sig_lock_token);
static int manager_started SPICULE_GUARDED_BY(__spicule_sig_lock_token);
static __plat_handle_t manager_wake SPICULE_GUARDED_BY(__spicule_sig_lock_token);

#if defined(_WIN32) || defined(_SPICULE_NATIVE_BUILD)
/* alarm() and ITIMER_REAL share one schedule. Preserve alarm()'s APC
 * wake of alertable waits, including waits not registered for the
 * process queue. setitimer()/ualarm() use the signal manager. */
static struct posix_timer real_timer SPICULE_GUARDED_BY(__spicule_sig_lock_token) =
    { .clock = CLOCK_MONOTONIC, .deadline_clock = CLOCK_MONOTONIC };
static struct posix_timer virtual_timer SPICULE_GUARDED_BY(__spicule_sig_lock_token);
static struct posix_timer prof_timer SPICULE_GUARDED_BY(__spicule_sig_lock_token);
static int real_timer_apc SPICULE_GUARDED_BY(__spicule_sig_lock_token);
static int itimer_exec_retired SPICULE_GUARDED_BY(__spicule_sig_lock_token);
static unsigned long real_timer_generation SPICULE_GUARDED_BY(__spicule_sig_lock_token);
#endif

static int clock_supported(clockid_t clock)
{
	return clock == CLOCK_REALTIME || clock == CLOCK_MONOTONIC ||
	       clock == CLOCK_PROCESS_CPUTIME_ID;
}

/* ts is required in both: timespec_valid() dereferences ts->tv_sec
 * unconditionally as its first operand, and timespec_ticks() the same
 * way via ts->tv_nsec, with no NULL check in either. Both of this file's
 * two call sites (timer_settime()'s `&value->it_value`/
 * `&value->it_interval`) are addresses of fields of value, itself
 * required below -- never NULL. ticks (timespec_ticks()'s own 2nd
 * parameter) is written (`*ticks = ...`) only on the success path, but
 * every real call site passes `&first`/`&interval`, on-stack locals,
 * never NULL. */
static int timespec_valid(const struct timespec *ts) __attribute__((nonnull(1)));
static int timespec_ticks(const struct timespec *ts, long long *ticks) __attribute__((nonnull(1, 2)));

static int timespec_valid(const struct timespec *ts)
{
	return ts->tv_sec >= 0 && ts->tv_nsec >= 0 && ts->tv_nsec < 1000000000L;
}

static int timespec_ticks(const struct timespec *ts, long long *ticks)
{
	long long subsecond = (ts->tv_nsec + 99L) / 100L;
	if (ts->tv_sec > (INT64_MAX - subsecond) / __TICKS_PER_SEC)
		return 0;
	*ticks = ts->tv_sec * __TICKS_PER_SEC + subsecond;
	return 1;
}

/* ts is required: ticks_timespec() writes ts->tv_sec/tv_nsec
 * unconditionally regardless of the `ticks < 0` clamp above it, with no
 * NULL check, and its only two call sites (timer_value()'s
 * `&value->it_value`/`&value->it_interval`) are field addresses of
 * value, itself required below -- never NULL. */
static void ticks_timespec(long long ticks, struct timespec *ts) __attribute__((nonnull(2)));
static void ticks_timespec(long long ticks, struct timespec *ts)
{
	if (ticks < 0) ticks = 0;
	ts->tv_sec = (time_t)(ticks / __TICKS_PER_SEC);
	ts->tv_nsec = (long)(ticks % __TICKS_PER_SEC) * 100L;
}

static int timer_owner_exited(const struct posix_timer *timer)
    __attribute__((nonnull(1), pure));
static int timer_owner_exited(const struct posix_timer *timer)
{
#ifdef _WIN32
	return timer->owner_exited;
#else
	(void)timer;
	return 0;
#endif
}

static long long clock_ticks(clockid_t clock)
{
	struct timespec now;
	if (clock_gettime(clock, &now) < 0) return -1;
	return __duration_ticks(now.tv_sec, now.tv_nsec);
}

static long long timer_clock_ticks(const struct posix_timer *timer)
    __attribute__((nonnull(1))) SPICULE_REQUIRES(__spicule_sig_lock_token);
static long long timer_clock_ticks(const struct posix_timer *timer)
{
	long long ticks;
#ifdef _WIN32
	if (timer->owner_exited) return timer->final_cpu_ticks;
#endif
	ticks = clock_ticks(timer->deadline_clock);
	return ticks < 0 && timer->deadline_clock >= -1 ? 0 : ticks;
}

#ifdef _WIN32
static void timer_clock_exit(clockid_t clock)
{
	int i, found = 0;
	long long ticks = 0;

	__sig_lock();
	for (i = 0; i < TIMER_MAX; i++) {
		if (!timers[i].active || timers[i].clock != clock) continue;
		/* A clock ID retires after this hook. Sample it once while
		 * still live, so a deadline crossed between polls is visible.
		 * The timer IDs remain valid for queries and deletion. */
		if (!found) ticks = timer_clock_ticks(&timers[i]);
		found = 1;
		timers[i].owner_exited = 1;
		timers[i].final_cpu_ticks = ticks;
	}
	if (found && manager_wake) __plat_timer_wake(manager_wake);
	__sig_unlock();
}

static int bind_thread_clock(clockid_t *clock) __attribute__((nonnull(1)));
static int bind_thread_clock(clockid_t *clock)
{
	clockid_t owner_clock;
	pthread_t owner;
	int error;

	if (*clock < -1 && clock_getres(*clock, 0) < 0) return -1;
	owner = pthread_self();
	if (!owner) { errno = EAGAIN; return -1; }
	error = pthread_getcpuclockid(owner, &owner_clock);
	if (error) { errno = error; return -1; }
	if (*clock != CLOCK_THREAD_CPUTIME_ID && *clock != owner_clock) {
		errno = ENOTSUP;
		return -1;
	}
	*clock = owner_clock;
	return 0;
}
#endif

static struct posix_timer *timer_lookup(timer_t id)
    SPICULE_REQUIRES(__spicule_sig_lock_token);
static struct posix_timer *timer_lookup(timer_t id)
{
	int i;
	for (i = 0; i < TIMER_MAX; i++)
		if (id == (timer_t)&timers[i] && timers[i].active) return &timers[i];
	return 0;
}

static void timer_signal(struct posix_timer *timer, long long expirations)
    __attribute__((nonnull(1))) SPICULE_REQUIRES(__spicule_sig_lock_token);
static void timer_signal(struct posix_timer *timer, long long expirations)
{
	siginfo_t si;

	if (timer->event.sigev_notify != SIGEV_SIGNAL) return;
	memset(&si, 0, sizeof si);
	si.si_signo = timer->event.sigev_signo;
	si.si_code = SI_TIMER;
	/* timer_lookup() and the manager only supply elements of timers. */
	si.si_timerid = (int)unsafe_assume_shared_provenance(timer - timers);
	si.si_overrun = expirations > DELAYTIMER_MAX ? DELAYTIMER_MAX : (int)(expirations - 1);
	si.si_value = timer->event.sigev_value;
	__sig_queue_timer_signal(&si);
}

static long long timer_expire(struct posix_timer *timer, long long now)
    SPICULE_REQUIRES(__spicule_sig_lock_token) __attribute__((nonnull(1)));
static long long timer_expire(struct posix_timer *timer, long long now)
{
	long long expirations, elapsed, base;
	if (!timer->due || now < timer->due) return 0;
	expirations = 1;
	if (timer->interval) {
		elapsed = now - timer->due;
		expirations += elapsed / timer->interval;
		/* Compute the first deadline after now without multiplying the
		 * possibly enormous expiration count by the interval. */
		base = now - elapsed % timer->interval;
		timer->due = timer->interval > INT64_MAX - base ?
			INT64_MAX : base + timer->interval;
	} else {
		timer->due = 0;
	}
	return expirations;
}

#if defined(_WIN32) || defined(_SPICULE_NATIVE_BUILD)
/* Process CPU is measured in 100 ns units. Sleeping advances the
 * deadlines only by CPU actually consumed by the process. */
static int cpu_itimer_ticks(long long *user, long long *total)
{
	long long kernel;
	if (__plat_process_cpu_ticks(&kernel, user) < 0) return -1;
	if (!__clock_combine_cpu_ticks(kernel, *user, total)) {
		errno = EOVERFLOW;
		return -1;
	}
	return 0;
}

static void cpu_itimer_expire(struct posix_timer *timer, int which, long long now)
    SPICULE_REQUIRES(__spicule_sig_lock_token) __attribute__((nonnull(1)));
static void cpu_itimer_expire(struct posix_timer *timer, int which, long long now)
{
	if (timer_expire(timer, now))
		__sig_queue_itimer_signal(which == ITIMER_VIRTUAL ? SIGVTALRM : SIGPROF);
}

static long long cpu_itimer_poll(void) SPICULE_REQUIRES(__spicule_sig_lock_token);
static long long cpu_itimer_poll(void)
{
	long long user, total;
	if (!virtual_timer.due && !prof_timer.due) return 0;
	if (cpu_itimer_ticks(&user, &total) == 0) {
		cpu_itimer_expire(&virtual_timer, ITIMER_VIRTUAL, user);
		cpu_itimer_expire(&prof_timer, ITIMER_PROF, total);
	}
	/* Queue through ordinary process signal delivery. A thread executing
	 * outside an alertable boundary may not dispatch the pending signal.
	 * Recheck measured CPU on the process timer's polling cadence.
	 * A transient sample failure leaves the deadlines armed. */
	return virtual_timer.due || prof_timer.due ? 1000000 : 0;
}

static void real_timer_expire(long long now) SPICULE_REQUIRES(__spicule_sig_lock_token);
static void real_timer_expire(long long now)
{
	if (timer_expire(&real_timer, now)) __sig_queue_itimer_signal(SIGALRM);
}

void __timer_alarm_apc_fire(unsigned long generation)
{
	int expired = 0;
	__sig_lock();
	/* NtSetTimer can queue an APC that cannot be withdrawn by cancel. */
	if (real_timer_apc && real_timer.due && generation == real_timer_generation) {
		real_timer.due = 0;
		__sig_queue_itimer_signal(SIGALRM);
		expired = 1;
	}
	__sig_unlock();
	if (expired) __sig_drain_pending();
}
#endif

/* Called under the signal lock before a wait or handler accepts the
 * notification. Include expirations the manager has not yet polled. */
int __timer_accept_signal(int timerid, int signo, int overrun)
{
	struct posix_timer *timer;
	long long missed;

	if (timerid < 0 || timerid >= TIMER_MAX) return overrun;
	timer = &timers[timerid];
	if (!timer->active || timer->event.sigev_notify != SIGEV_SIGNAL ||
	    timer->event.sigev_signo != signo) return overrun;

	missed = timer_expire(timer, timer_clock_ticks(timer));
	if (missed > DELAYTIMER_MAX - overrun) overrun = DELAYTIMER_MAX;
	else overrun += (int)missed;
	timer->overrun = overrun;
	return overrun;
}

static void *timer_callback_entry(void *argument) __attribute__((nonnull(1)));
static void *timer_callback_entry(void *argument)
{
	struct timer_callback callback = *(struct timer_callback *)argument;
	free(argument);
	callback.function(callback.value);
	return 0;
}

static void timer_notify_thread(const struct timer_notification *notification)
    __attribute__((nonnull(1)));
static void timer_notify_thread(const struct timer_notification *notification)
{
	struct timer_callback *callback = malloc(sizeof *callback);
	pthread_t thread;
	if (!callback) return;
	*callback = notification->callback;
	if (pthread_create(&thread, &notification->attr, timer_callback_entry, callback))
		free(callback);
}

static void timer_manager(void)
{
	struct timer_notification notifications[TIMER_MAX];
	__plat_thread_tls_fixup();
	for (;;) {
		long long nearest = 0;
		__plat_handle_t wake;
		int i, count = 0;

		__sig_lock();
		for (i = 0; i < TIMER_MAX; i++) {
			struct posix_timer *timer = &timers[i];
			long long now, left, expirations;
			if (!timer->active || !timer->due) continue;
			now = timer_clock_ticks(timer);
			if (now < 0) {
				if (timer_owner_exited(timer)) timer->due = 0;
				else if (!nearest || nearest > 100000) nearest = 100000;
				continue;
			}
			expirations = timer_expire(timer, now);
			if (expirations && timer->event.sigev_notify == SIGEV_THREAD) {
				struct timer_notification *notification = &notifications[count++];
				notification->callback.function = timer->event.sigev_notify_function;
				notification->callback.value = timer->event.sigev_value;
				notification->attr = timer->thread_attr;
				timer->overrun = expirations > DELAYTIMER_MAX ? DELAYTIMER_MAX : (int)(expirations - 1);
			} else if (expirations) {
				timer_signal(timer, expirations);
			}
			if (timer_owner_exited(timer)) timer->due = 0;
			if (!timer->due) continue;
			left = timer->due - now;
			if (left < 0) left = 0;
			/* CPU clocks have no fixed wall-clock deadline. Sample them
			 * periodically while giving wall clocks their exact deadline. */
			if (timer->clock == CLOCK_PROCESS_CPUTIME_ID && left > 1000000)
				left = 1000000; /* 100 ms */
#ifdef _WIN32
			if (timer->clock < -1 && left > 100000)
				left = 100000; /* 10 ms */
#endif
			if (!nearest || left < nearest) nearest = left;
		}
#if defined(_WIN32) || defined(_SPICULE_NATIVE_BUILD)
		if (!real_timer_apc && real_timer.due) {
			long long now = timer_clock_ticks(&real_timer);
			long long left;
			real_timer_expire(now);
			left = real_timer.due ? real_timer.due - now : 0;
			if (left && (!nearest || left < nearest)) nearest = left;
		}
		long long cpu_poll = cpu_itimer_poll();
		if (cpu_poll && (!nearest || cpu_poll < nearest)) nearest = cpu_poll;
#endif
		wake = manager_wake;
		__sig_unlock();
		/* Creating a pthread can acquire the signal lock. Recheck deadlines
		 * after dispatch, since spawning threads consumes time. */
		if (count) {
			for (i = 0; i < count; i++) timer_notify_thread(&notifications[i]);
			continue;
		}

		__plat_timer_manager_wait(wake, nearest, nearest != 0);
	}
}

static int start_manager(void) SPICULE_REQUIRES(__spicule_sig_lock_token);
static int start_manager(void)
{
	__plat_handle_t wake;
	if (manager_started) return 0;
	if (__plat_timer_manager_start(timer_manager, &wake) < 0) return -1;
	manager_wake = wake;
	manager_started = 1;
	return 0;
}

static int timer_thread_attributes(pthread_attr_t *attr, const struct sigevent *event)
    __attribute__((nonnull(1, 2)));
static int timer_thread_attributes(pthread_attr_t *attr, const struct sigevent *event)
{
	struct sched_param param = {0};
	int inherit, error;
	if (event->sigev_notify_attributes)
		*attr = *(const pthread_attr_t *)event->sigev_notify_attributes;
	else {
		error = pthread_attr_init(attr);
		if (error) return error;
	}
	error = pthread_attr_setdetachstate(attr, PTHREAD_CREATE_DETACHED);
	if (error) return error;
	error = pthread_attr_getinheritsched(attr, &inherit);
	if (error || inherit == PTHREAD_EXPLICIT_SCHED) return error;
	/* Use the manager's default scheduling without registering the
	 * permanent service thread in pthread's count of application threads. */
	error = pthread_attr_setschedpolicy(attr, SCHED_OTHER);
	if (error) return error;
	error = pthread_attr_setschedparam(attr, &param);
	if (error) return error;
	return pthread_attr_setinheritsched(attr, PTHREAD_EXPLICIT_SCHED);
}

int timer_create(clockid_t clock, struct sigevent *event, timer_t *id)
{
	struct posix_timer *timer = 0;
	pthread_attr_t thread_attr;
	int i;

#ifdef _WIN32
	if (clock == CLOCK_THREAD_CPUTIME_ID || clock < -1) {
		if (bind_thread_clock(&clock) < 0) return -1;
	} else
#endif
	if (!clock_supported(clock)) { errno = EINVAL; return -1; }
	if (event && event->sigev_notify != SIGEV_SIGNAL &&
	    event->sigev_notify != SIGEV_NONE && event->sigev_notify != SIGEV_THREAD) {
		errno = EINVAL;
		return -1;
	}
	if (event && event->sigev_notify == SIGEV_THREAD) {
		if (!event->sigev_notify_function) { errno = EINVAL; return -1; }
		i = timer_thread_attributes(&thread_attr, event);
		if (i) { errno = i; return -1; }
	}
	if (event && event->sigev_notify == SIGEV_SIGNAL &&
	    (event->sigev_signo <= 0 || event->sigev_signo >= _NSIG)) {
		errno = EINVAL;
		return -1;
	}
	__sig_lock();
	for (i = 0; i < TIMER_MAX; i++)
		if (!timers[i].active) { timer = &timers[i]; break; }
	if (!timer) { __sig_unlock(); errno = EAGAIN; return -1; }
	if ((!event || event->sigev_notify != SIGEV_NONE) &&
	    start_manager() < 0) { __sig_unlock(); return -1; }
	memset(timer, 0, sizeof *timer);
	timer->active = 1;
	timer->clock = clock;
	timer->deadline_clock = clock;
#ifdef _WIN32
	if (clock < -1) __pthread_clock_set_exit_hook(timer_clock_exit);
#endif
	if (event) {
		timer->event = *event;
		if (event->sigev_notify == SIGEV_THREAD) {
			timer->thread_attr = thread_attr;
			timer->event.sigev_notify_attributes = 0;
		}
	}
	else {
		timer->event.sigev_notify = SIGEV_SIGNAL;
		timer->event.sigev_signo = SIGALRM;
		timer->event.sigev_value.sival_ptr = timer;
	}
	*id = (timer_t)timer;
	__sig_unlock();
	return 0;
}

/* Both required: timer->due is dereferenced unconditionally to compute
 * `left`, and value->it_value/it_interval (via ticks_timespec(), which
 * requires its own ts nonnull -- see above) unconditionally too, with no
 * NULL check on either. Both real call sites -- timer_settime()'s `if
 * (old) timer_value(timer, old);` (old already proven truthy by the
 * guard) and timer_gettime()'s own `value` (itself forwarded from a
 * caller that never passes NULL, see below) -- always supply a real
 * object. */
static int timer_value(struct posix_timer *timer, struct itimerspec *value)
    SPICULE_REQUIRES(__spicule_sig_lock_token) __attribute__((nonnull(1, 2)));
static int timer_value(struct posix_timer *timer, struct itimerspec *value)
{
	long long left = 0;

	if (timer_owner_exited(timer)) {
		memset(value, 0, sizeof *value);
		return 0;
	}
	if (timer->due) {
		long long now = timer_clock_ticks(timer);
		if (now < 0) return -1;
#ifdef _WIN32
		/* SIGEV_NONE timers are evaluated on demand. Advance an
		 * expired periodic thread timer to its next CPU deadline. */
		if (timer->clock < -1 && timer->event.sigev_notify == SIGEV_NONE)
			timer_expire(timer, now);
#endif
		if (timer->due) left = timer->due - now;
	}
	ticks_timespec(left, &value->it_value);
	ticks_timespec(timer->interval, &value->it_interval);
	return 0;
}

int timer_settime(timer_t id, int flags, const struct itimerspec *value,
                  struct itimerspec *old)
{
	struct posix_timer *timer;
	long long first, interval, now;
	clockid_t deadline_clock;

	if ((flags & ~TIMER_ABSTIME) || !timespec_valid(&value->it_value) ||
	    !timespec_valid(&value->it_interval)) { errno = EINVAL; return -1; }
	if (!timespec_ticks(&value->it_value, &first) ||
	    !timespec_ticks(&value->it_interval, &interval)) {
		errno = EOVERFLOW;
		return -1;
	}
	__sig_lock();
	timer = timer_lookup(id);
	if (!timer) { __sig_unlock(); errno = EINVAL; return -1; }
	if (timer_owner_exited(timer)) { __sig_unlock(); errno = ESRCH; return -1; }
	if (old && timer_value(timer, old) < 0) { __sig_unlock(); return -1; }
	/* A relative realtime timer measures elapsed time. An absolute
	 * realtime deadline still follows the wall clock. */
	deadline_clock = timer->clock;
	if (deadline_clock == CLOCK_REALTIME && !(flags & TIMER_ABSTIME))
		deadline_clock = CLOCK_MONOTONIC;
	if (first && !(flags & TIMER_ABSTIME)) {
		now = clock_ticks(deadline_clock);
		if (now < 0) { __sig_unlock(); return -1; }
		if (first > INT64_MAX - now) {
			__sig_unlock();
			errno = EOVERFLOW;
			return -1;
		}
	}
	/* Keep expirations that occurred before replacing the old schedule. */
	if (timer->due && timer->event.sigev_notify == SIGEV_SIGNAL) {
		long long expired = timer_expire(timer, timer_clock_ticks(timer));
		if (expired) timer_signal(timer, expired);
	}
	timer->deadline_clock = deadline_clock;
	timer->interval = interval;
	if (!first) timer->due = 0;
	else if (flags & TIMER_ABSTIME) timer->due = first;
	else timer->due = now + first;
	if (manager_wake) __plat_timer_wake(manager_wake);
	__sig_unlock();
	return 0;
}

int timer_gettime(timer_t id, struct itimerspec *value)
{
	struct posix_timer *timer;
	int result;

	__sig_lock();
	timer = timer_lookup(id);
	if (!timer) { __sig_unlock(); errno = EINVAL; return -1; }
	result = timer_value(timer, value);
	__sig_unlock();
	return result;
}

int timer_getoverrun(timer_t id)
{
	struct posix_timer *timer;
	int result;
	__sig_lock();
	timer = timer_lookup(id);
	if (!timer) { __sig_unlock(); errno = EINVAL; return -1; }
	result = timer->overrun;
	__sig_unlock();
	return result;
}

int timer_delete(timer_t id)
{
	struct posix_timer *timer;
	__sig_lock();
	timer = timer_lookup(id);
	if (!timer) { __sig_unlock(); errno = EINVAL; return -1; }
	if (timer->event.sigev_notify == SIGEV_SIGNAL)
		__sig_discard_timer_signal((int)unsafe_assume_shared_provenance(timer - timers));
	memset(timer, 0, sizeof *timer);
	if (manager_wake) __plat_timer_wake(manager_wake);
	__sig_unlock();
	return 0;
}

#if defined(_WIN32) || defined(_SPICULE_NATIVE_BUILD)
static struct posix_timer *itimer_schedule(int which)
    SPICULE_REQUIRES(__spicule_sig_lock_token);
static struct posix_timer *itimer_schedule(int which)
{
	switch (which) {
	case ITIMER_REAL: return &real_timer;
	case ITIMER_VIRTUAL: return &virtual_timer;
	case ITIMER_PROF: return &prof_timer;
	default: errno = EINVAL; return NULL;
	}
}

static int cpu_itimer_now(int which, long long *now)
{
	long long user, total;
	if (cpu_itimer_ticks(&user, &total) < 0) return -1;
	*now = which == ITIMER_VIRTUAL ? user : total;
	return 0;
}

static int timevals_valid(const struct timeval *value)
{
	return value->tv_sec >= 0 && value->tv_usec >= 0 && value->tv_usec < 1000000;
}

static int timeval_ticks(const struct timeval *value, long long *ticks)
{
	long long subsecond = value->tv_usec * 10;
	if (value->tv_sec > (INT64_MAX - subsecond) / __TICKS_PER_SEC) return 0;
	*ticks = value->tv_sec * __TICKS_PER_SEC + subsecond;
	return 1;
}

static void ticks_timeval(long long ticks, struct timeval *value)
{
	long long us = ticks / 10 + (ticks % 10 != 0);
	value->tv_sec = us / 1000000;
	value->tv_usec = us % 1000000;
}

static long long real_timer_now(void) SPICULE_REQUIRES(__spicule_sig_lock_token);
static long long real_timer_now(void)
{
	return real_timer_apc ? __plat_time_now() : timer_clock_ticks(&real_timer);
}

/* Pointers returned by itimer_schedule() alias guarded objects. Pass
 * the signal lock requirement to the helpers that access those objects. */
static long long itimer_remaining(const struct posix_timer *timer, long long now)
    SPICULE_REQUIRES(__spicule_sig_lock_token) __attribute__((nonnull(1)));
static long long itimer_remaining(const struct posix_timer *timer, long long now)
{
	return timer->due > now ? timer->due - now : 0;
}

static void itimer_value(const struct posix_timer *timer, long long now,
                         struct itimerval *out)
    SPICULE_REQUIRES(__spicule_sig_lock_token) __attribute__((nonnull(1, 3)));
static void itimer_value(const struct posix_timer *timer, long long now,
                         struct itimerval *out)
{
	ticks_timeval(itimer_remaining(timer, now), &out->it_value);
	ticks_timeval(timer->interval, &out->it_interval);
}

int getitimer(int which, struct itimerval *value)
{
	long long now = 0;
	__sig_lock();
	struct posix_timer *timer = itimer_schedule(which);
	if (!timer) { __sig_unlock(); return -1; }
	if (!value) { __sig_unlock(); errno = EFAULT; return -1; }
	if (which == ITIMER_REAL) {
		now = real_timer_now();
		if (!real_timer_apc) real_timer_expire(now);
	} else if (timer->due) {
		if (cpu_itimer_now(which, &now) < 0) { __sig_unlock(); return -1; }
		cpu_itimer_expire(timer, which, now);
	}
	itimer_value(timer, now, value);
	__sig_unlock();
	return 0;
}

int setitimer(int which, const struct itimerval *restrict value,
              struct itimerval *restrict old)
{
	long long now = 0, old_now, first, interval;
	if (which != ITIMER_REAL && which != ITIMER_VIRTUAL && which != ITIMER_PROF) {
		errno = EINVAL;
		return -1;
	}
	if (!value) { errno = EFAULT; return -1; }
	if (!timevals_valid(&value->it_value) || !timevals_valid(&value->it_interval)) {
		errno = EINVAL;
		return -1;
	}
	if (!timeval_ticks(&value->it_value, &first) ||
	    !timeval_ticks(&value->it_interval, &interval)) {
		errno = EOVERFLOW;
		return -1;
	}

	__sig_lock();
	if (itimer_exec_retired) {
		__sig_unlock();
		errno = ESRCH;
		return -1;
	}
	struct posix_timer *timer = itimer_schedule(which);
	if (!timer) { __sig_unlock(); return -1; }
	if (which == ITIMER_REAL) {
		now = timer_clock_ticks(timer);
	} else if ((first || timer->due) && cpu_itimer_now(which, &now) < 0) {
		__sig_unlock();
		return -1;
	}
	if (first > INT64_MAX - now) {
		__sig_unlock();
		errno = EOVERFLOW;
		return -1;
	}
	if (first && start_manager() < 0) { __sig_unlock(); return -1; }

	/* Once the replacement is viable, account for any expiration that
	 * occurred before the change and publish the new schedule atomically. */
	old_now = now;
	if (which == ITIMER_REAL) {
		if (real_timer_apc) old_now = __plat_time_now();
		real_timer_expire(old_now);
		if (real_timer_apc) __plat_alarm_cancel();
		++real_timer_generation;
		real_timer_apc = 0;
	} else {
		cpu_itimer_expire(timer, which, now);
	}
	if (old) itimer_value(timer, old_now, old);
	timer->interval = interval;
	timer->due = first ? now + first : 0;
	if (manager_wake) __plat_timer_wake(manager_wake);
	__sig_unlock();
	return 0;
}

unsigned alarm(unsigned seconds)
{
	long long now, old_now, old_seconds, remaining;
	unsigned long generation;

	__sig_lock();
	if (itimer_exec_retired) { __sig_unlock(); return 0; }
	old_now = real_timer_now();
	real_timer_expire(old_now);
	remaining = itimer_remaining(&real_timer, old_now);
	old_seconds = remaining / __TICKS_PER_SEC + (remaining % __TICKS_PER_SEC != 0);
	generation = real_timer_generation + 1;
	if (seconds) {
		now = __plat_time_now() + (long long)seconds * __TICKS_PER_SEC;
		if (__plat_alarm_arm(now, generation) < 0) {
			__sig_unlock();
			return old_seconds > UINT_MAX ? UINT_MAX : (unsigned)old_seconds;
		}
	} else {
		if (real_timer_apc) __plat_alarm_cancel();
		now = 0;
	}
	real_timer_generation = generation;
	real_timer_apc = seconds != 0;
	real_timer.interval = 0;
	real_timer.due = now;
	if (manager_wake) __plat_timer_wake(manager_wake);
	__sig_unlock();
	return old_seconds > UINT_MAX ? UINT_MAX : (unsigned)old_seconds;
}

static void cpu_exec_snapshot(const struct posix_timer *timer, long long now,
                              int sig, struct __itimer_exec_schedule *saved)
    SPICULE_REQUIRES(__spicule_sig_lock_token) __attribute__((nonnull(1, 4)));

static void cpu_exec_snapshot(const struct posix_timer *timer, long long now,
                              int sig, struct __itimer_exec_schedule *saved)
{
	/* Project expiration onto a copy. A failed exec leaves even an
	 * overdue source schedule for its ordinary delivery path. */
	struct posix_timer projected = { .due = timer->due, .interval = timer->interval };
	saved->flags = __sig_itimer_exec_flags(sig);
	if (timer_expire(&projected, now)) saved->flags |= __ITIMER_EXEC_PENDING;
	saved->value = itimer_remaining(&projected, now);
	saved->interval = projected.interval;
}

int __itimer_exec_snapshot(struct __itimer_exec_state *state)
{
	long long user = 0, total = 0;
	if ((virtual_timer.due || prof_timer.due) && cpu_itimer_ticks(&user, &total) < 0)
		return -1;
	state->real.value = real_timer.due;
	state->real.interval = real_timer.interval;
	state->real.flags = __sig_itimer_exec_flags(SIGALRM);
	if (real_timer_apc) state->real.flags |= __ITIMER_EXEC_APC;
	cpu_exec_snapshot(&virtual_timer, user, SIGVTALRM, &state->virtual);
	cpu_exec_snapshot(&prof_timer, total, SIGPROF, &state->prof);
	return 0;
}

void __itimer_exec_retire(void)
{
	if (real_timer_apc) __plat_alarm_cancel();
	real_timer = (struct posix_timer){ .clock = CLOCK_MONOTONIC, .deadline_clock = CLOCK_MONOTONIC };
	virtual_timer = (struct posix_timer){0};
	prof_timer = (struct posix_timer){0};
	real_timer_apc = 0;
	itimer_exec_retired = 1;
	++real_timer_generation;
	__sig_itimer_exec_retire(SIGALRM);
	__sig_itimer_exec_retire(SIGVTALRM);
	__sig_itimer_exec_retire(SIGPROF);
	if (manager_wake) __plat_timer_wake(manager_wake);
}

/* Written by the descriptor RuntimeData decoder and consumed by the
 * same CRT thread before running constructors or application code. */
static struct __itimer_exec_state startup_timer;
static int startup_timer_valid;

void __itimer_exec_stage(const struct __itimer_exec_state *state)
{
	startup_timer = *state;
	startup_timer_valid = 1;
}

int __itimer_exec_startup(void)
{
	const struct __itimer_exec_state *state = &startup_timer;
	long long user = 0, total = 0;
	if (!startup_timer_valid) return 0;
	startup_timer_valid = 0;

	__sig_lock();
	if ((state->virtual.value || state->prof.value) && cpu_itimer_ticks(&user, &total) < 0)
		goto fail;
	__sig_itimer_exec_restore(SIGALRM, state->real.flags);
	__sig_itimer_exec_restore(SIGVTALRM, state->virtual.flags);
	__sig_itimer_exec_restore(SIGPROF, state->prof.flags);
	real_timer.due = state->real.value;
	real_timer.interval = state->real.interval;
	real_timer_apc = (state->real.flags & __ITIMER_EXEC_APC) != 0;
	/* The replacement's CPU counters started at zero. Its loader CPU
	 * counts toward the inherited budgets; CPU the parent stand-in
	 * consumes after taking its snapshot does not. */
	virtual_timer.due = state->virtual.value;
	virtual_timer.interval = state->virtual.interval;
	prof_timer.due = state->prof.value;
	prof_timer.interval = state->prof.interval;
	real_timer_expire(real_timer_now());
	cpu_itimer_expire(&virtual_timer, ITIMER_VIRTUAL, user);
	cpu_itimer_expire(&prof_timer, ITIMER_PROF, total);

	if (real_timer_apc && real_timer.due) {
		unsigned long generation = ++real_timer_generation;
		if (__plat_alarm_arm(real_timer.due, generation) < 0) goto fail;
	}
	if ((!real_timer_apc && real_timer.due) || virtual_timer.due || prof_timer.due) {
		if (start_manager() < 0) goto fail;
		__plat_timer_wake(manager_wake);
	}
	__sig_unlock();
	__sig_drain_pending();
	return 0;

fail:
	__sig_unlock();
	return -1;
}
#endif

/* Only the calling thread survived the fork, and the child has not
 * initialized its new signal lock or started any service thread. */
void __timer_reinit_after_fork(void) SPICULE_NO_THREAD_SAFETY_ANALYSIS;
void __timer_reinit_after_fork(void)
{
	memset(timers, 0, sizeof timers);
	manager_started = 0;
	manager_wake = __PLAT_HANDLE_NULL;
#if defined(_WIN32) || defined(_SPICULE_NATIVE_BUILD)
	real_timer = (struct posix_timer){ .clock = CLOCK_MONOTONIC, .deadline_clock = CLOCK_MONOTONIC };
	virtual_timer = (struct posix_timer){0};
	prof_timer = (struct posix_timer){0};
	real_timer_apc = 0;
	itimer_exec_retired = 0;
	++real_timer_generation;
	__plat_alarm_reset_after_fork();
#endif
}

// NOLINTEND(misc-include-cleaner)
