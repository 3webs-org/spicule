/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin implementation of src/internal/plat_select.h, mirroring
 * src/select/linux/plat_select.c over poll(2) and FIONREAD. Every
 * handle reaching these calls is a boxed descriptor, including the
 * signal wake event (a kqueue, see src/signal/darwin/plat_signal.c).
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <sys/select.h>
#include "libc.h"
#include "plat_select.h"
#include "plat_time.h"
#include "darwin/kern.h"
#include "darwin/abi.h"

static int poll_ms(long long ticks)
{
	long long ms = (ticks + 9999) / 10000;
	return ms > 0x7fffffffLL ? 0x7fffffff : (int)ms;
}

static short probe(__plat_handle_t h, short events, int *ok)
{
	struct dw_pollfd pfd;
	pfd.fd = __darwin_unbox(h);
	pfd.events = events;
	pfd.revents = 0;
	*ok = __k_poll(&pfd, 1, 0) >= 0;
	return pfd.revents;
}

int __plat_pipe_probe(__plat_handle_t h, unsigned long *read_avail, unsigned long *write_quota)
{
	int ok, avail = 0;
	short rev = probe(h, DW_POLLIN | DW_POLLOUT, &ok);
	if (!ok || (rev & (DW_POLLHUP | DW_POLLERR | DW_POLLNVAL))) return 0;
	if (__k_ioctl(__darwin_unbox(h), DW_FIONREAD, &avail) < 0 || avail < 0) avail = 0;
	*read_avail = (unsigned long)avail;
	*write_quota = (rev & DW_POLLOUT) ? 1UL : 0UL;
	return 1;
}

int __plat_pipe_wqa_trustworthy(void)
{
	return 1;
}

int __plat_wait_ready(__plat_handle_t h)
{
	int ok;
	short rev = probe(h, DW_POLLIN, &ok);
	return ok && (rev & (DW_POLLIN | DW_POLLHUP | DW_POLLERR)) != 0;
}

int __plat_console_ready(__plat_handle_t h) { return __plat_wait_ready(h); }
__plat_handle_t __plat_console_wait(__plat_handle_t h) { return h; }

void __plat_socket_probe(__plat_handle_t h, int *canread, int *canwrite, int *hup)
{
	int ok;
	short rev = probe(h, DW_POLLIN | DW_POLLOUT, &ok);
	if (!ok) {
		*canread = *canwrite = *hup = 1;
		return;
	}
	*canread = (rev & DW_POLLIN) != 0;
	*canwrite = (rev & DW_POLLOUT) != 0;
	*hup = (rev & (DW_POLLHUP | DW_POLLERR | DW_POLLNVAL)) != 0;
	if (*hup) *canread = *canwrite = 1;
}

void __plat_wait_multiple(const __plat_handle_t *handles, int nhandles, long long wait_ticks, int infinite)
{
	struct dw_pollfd pfds[FD_SETSIZE + 1];
	int i, n = nhandles > FD_SETSIZE + 1 ? FD_SETSIZE + 1 : nhandles;
	for (i = 0; i < n; i++) {
		pfds[i].fd = __darwin_unbox(handles[i]);
		pfds[i].events = DW_POLLIN;
		pfds[i].revents = 0;
	}
	if (!__darwin_run_apcs())
		__k_poll(pfds, (unsigned)n, infinite ? -1 : poll_ms(wait_ticks));
	__darwin_run_apcs();
}

void __plat_delay(long long wait_ticks, int infinite)
{
	__darwin_sleep_ns(infinite ? 0x7fffffffLL * 1000000000LL : wait_ticks * 100LL);
}

long long __plat_now_100ns(void)
{
	long long count, freq;
	__plat_perfcounter_get(&count, &freq);
	return count / 100LL;
}

// NOLINTEND(misc-include-cleaner)
