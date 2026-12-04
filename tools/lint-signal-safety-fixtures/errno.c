// SPDX-FileCopyrightText: (C) 2026 Gavin John
// SPDX-License-Identifier: GPL-3.0-or-later

#include "../../include/ownership.h"

/* Model the public declaration without importing host libc's errno macro. */
async_signal_safe
int *__errno_location(void);
#define errno (*__errno_location())

typedef void (*handler_t)(int);
async_signal_safe
handler_t signal(int, handler_t);
async_signal_safe
int close(int);
int *unproved_location(void);

static void save_errno(int sig) {
  int saved_errno = errno;
  (void)sig;
  (void)close(-1);
  errno = saved_errno;
}

static void unsafe_accessor(int sig) {
  (void)sig;
  (void)*unproved_location(); /* signal-safety-expect */
}

void install(int which) {
  if (which)
    signal(1, save_errno);
  else
    signal(1, unsafe_accessor);
}
