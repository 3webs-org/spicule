/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

#include "libc.h"

/* These pilots link signal delivery without the timer manager. No
 * library-owned timer notification can enter their pending queues. */
int __timer_accept_signal(int timerid, int signo, int overrun)
{
	(void)timerid;
	(void)signo;
	return overrun;
}
