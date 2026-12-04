/* SPDX-FileCopyrightText: (C) 2026 Gavin John */
/* SPDX-License-Identifier: GPL-3.0-or-later
 *
 * A clear violation for tools/lint.sh's `lockset` stage: the guarded
 * global is touched with the lock that guards it never acquired at all.
 * Self-contained -- its own local attribute macros, no spicule headers --
 * so this is a fixture on Clang's -Wthread-safety feature itself, not on
 * src/internal/thread_annotations.h.
 */
#define CAPABILITY(x) __attribute__((capability(x)))
#define GUARDED_BY(x) __attribute__((guarded_by(x)))
#define ACQUIRE(...) __attribute__((acquire_capability(__VA_ARGS__)))
#define RELEASE(...) __attribute__((release_capability(__VA_ARGS__)))
#define REQUIRES(...) __attribute__((requires_capability(__VA_ARGS__)))

typedef struct CAPABILITY("mutex") mutex { int locked; } mutex_t;

void mutex_lock(mutex_t *m) ACQUIRE(m);
void mutex_unlock(mutex_t *m) RELEASE(m);

static mutex_t g_lock;
static int g_counter GUARDED_BY(g_lock);

/* No mutex_lock()/mutex_unlock() anywhere in sight: -Wthread-safety must
 * report this write as unguarded. */
void increment_without_locking(void)
{
	g_counter++;
}

/* The timer-manager shape: publish under the signal lock, then wait with
 * a local handle snapshot rather than reading shared state after unlock. */
static int timer_wake GUARDED_BY(g_lock);
static int timer_snapshot(void) REQUIRES(g_lock);
static int timer_snapshot(void)
{
	return timer_wake;
}

int timer_wait_handle_after_unlock(int new_handle)
{
	mutex_lock(&g_lock);
	timer_wake = new_handle;
	mutex_unlock(&g_lock);
	return timer_wake;
}

int timer_wait_handle_without_lock(void)
{
	return timer_snapshot();
}

/* An interval timer selector returns an alias of a guarded object.
 * The read helper carries the lock requirement across that alias. */
struct timer_schedule { int due; };
static struct timer_schedule interval_timer GUARDED_BY(g_lock);

static struct timer_schedule *select_interval_timer(void) REQUIRES(g_lock);
static struct timer_schedule *select_interval_timer(void)
{
	return &interval_timer;
}

static int read_interval_deadline(const struct timer_schedule *timer) REQUIRES(g_lock);
static int read_interval_deadline(const struct timer_schedule *timer)
{
	return timer->due;
}

int read_selected_interval_after_unlock(void)
{
	mutex_lock(&g_lock);
	const struct timer_schedule *timer = select_interval_timer();
	mutex_unlock(&g_lock);
	return read_interval_deadline(timer);
}

struct start_slot { int in_use GUARDED_BY(g_lock); };

void release_start_slot_without_lock(struct start_slot *slot)
{
	slot->in_use = 0;
}
