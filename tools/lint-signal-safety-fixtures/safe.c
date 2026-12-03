/* SPDX-FileCopyrightText: (C) 2026 Gavin John */
/* SPDX-License-Identifier: GPL-3.0-or-later */

#include "../../include/ownership.h"

typedef int sig_atomic_t;
typedef void (*handler_t)(int);
async_signal_safe
handler_t signal(int, handler_t);
async_signal_safe
long write(int, const void *, unsigned long);

static volatile sig_atomic_t observed;

static void safe_handler(int number) {
  observed = number;
  write(2, "signal\n", 7);
}

void install_safe(void) { signal(1, safe_handler); }

typedef void (*siginfo_handler_t)(int, void *, void *);
struct sigaction {
  union {
    handler_t sa_handler;
    siginfo_handler_t sa_sigaction;
  } callback;
  int flags;
};
int sigaction(int, const struct sigaction *, struct sigaction *);
void *malloc(unsigned long);

static void unused_handler(int number) {
  (void)number;
  malloc(16);
}

void install_safe_action(void) {
  struct sigaction unrelated;
  struct sigaction action;
  unrelated.callback.sa_handler = unused_handler;
  action.callback.sa_handler = safe_handler;
  sigaction(1, &action, 0);
}

static __thread unsigned long thread_observed;
static const int step = 1;

signal_thread_accounting
static void record_signal(void) {
  thread_observed += step;
}

static unsigned long count_signals(void) signal_thread_accounting;
static unsigned long count_signals(void) {
  return thread_observed;
}
