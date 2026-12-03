/* SPDX-FileCopyrightText: (C) 2026 Gavin John */
/* SPDX-License-Identifier: GPL-3.0-or-later */

#include "../../include/ownership.h"

typedef void (*handler_t)(int);
async_signal_safe
handler_t signal(int, handler_t);
void *malloc(unsigned long);

static int observed;

static void unsafe_handler(int number) {
  observed = number; /* signal-safety-expect */
  malloc(16); /* signal-safety-expect */
}

void install_unsafe(void) { signal(1, unsafe_handler); }

typedef void (*siginfo_handler_t)(int, void *, void *);
struct sigaction {
  union {
    handler_t sa_handler;
    siginfo_handler_t sa_sigaction;
  } callback;
  int flags;
};
int sigaction(int, const struct sigaction *, struct sigaction *);

static void unsafe_assigned_handler(int number) {
  malloc(32); /* signal-safety-expect */

  observed = number; /* signal-safety-expect */
}

static void unsafe_initialized_handler(int number, void *info, void *context) {
  observed = number; /* signal-safety-expect */
  (void)info;
  (void)context;
}

static void unsafe_inline_handler(int number) {
  observed = number; /* signal-safety-expect */
}

void install_unsafe_actions(void) {
  struct sigaction assigned;
  assigned.callback.sa_handler = unsafe_assigned_handler;
  sigaction(1, &assigned, 0);

  struct sigaction initialized = {
      .callback.sa_sigaction = unsafe_initialized_handler, .flags = 4};
  sigaction(2, &initialized, 0);

  sigaction(3, &(struct sigaction){.callback.sa_handler = unsafe_inline_handler},
            0);
}

static unsigned long global_count;
static _Atomic unsigned long global_atomic_count;
void opaque_record(void);

signal_thread_accounting
static void wrong_record(void) {
  global_count++; /* signal-safety-expect */
  opaque_record(); /* signal-safety-expect */
}

static unsigned long wrong_count(void) signal_thread_accounting;
static unsigned long wrong_count(void) {
  return global_atomic_count; /* signal-safety-expect */
}
