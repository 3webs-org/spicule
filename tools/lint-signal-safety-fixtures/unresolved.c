/* SPDX-FileCopyrightText: (C) 2026 Gavin John */
/* SPDX-License-Identifier: GPL-3.0-or-later */

typedef void (*handler_t)(int);
handler_t signal(int, handler_t);

static void handler(int number) {
  (void)number;
}

void install_handlers(handler_t unresolved) {
  signal(1, handler);
  signal(2, unresolved);
}
