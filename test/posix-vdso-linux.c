/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include "../src/internal/linux/vdso.h"

/* Linux seccomp's classic BPF filter layout. Reject only the clock syscall
 * in this test process. Both public clocks must still work through the vDSO. */
int main(void)
{
#if defined(__aarch64__) || (defined(__riscv) && __riscv_xlen == 64)
	const long prctl_nr = 167;
	enum { clock_nr = 113 };
#elif defined(__x86_64__)
	const long prctl_nr = 157;
	enum { clock_nr = 228 };
#else
	const long prctl_nr = 172;
	enum { clock_nr = 403 }; /* clock_gettime64 */
#endif
	struct {
		unsigned short code;
		unsigned char yes, no;
		unsigned int k;
	} filter[] = {
		{0x20, 0, 0, 0},                       /* load seccomp_data.nr */
		{0x15, 0, 1, clock_nr},                /* compare syscall number */
		{0x06, 0, 0, 0x00050000u | EPERM},     /* SECCOMP_RET_ERRNO */
		{0x06, 0, 0, 0x7fff0000u},             /* SECCOMP_RET_ALLOW */
	};
	struct {
		unsigned short len;
		void *filter;
	} program = {sizeof filter / sizeof filter[0], filter};
	const long no_auxv[] = {0, 0};
	struct timespec now;

	if (syscall(prctl_nr, 38L, 1L, 0L, 0L, 0L, 0L) < 0 || /* PR_SET_NO_NEW_PRIVS */
	    syscall(prctl_nr, 22L, 2L, (long)&program, 0L, 0L, 0L) < 0) { /* PR_SET_SECCOMP, FILTER */
		perror("install clock syscall filter");
		return 1;
	}
	if (syscall(clock_nr, (long)CLOCK_MONOTONIC, (long)&now, 0L, 0L, 0L, 0L) != -1 ||
	    errno != EPERM) {
		puts("raw clock syscall did not return EPERM");
		return 1;
	}
	if (clock_gettime(CLOCK_MONOTONIC, &now) || now.tv_sec < 0 ||
	    now.tv_nsec < 0 || now.tv_nsec >= 1000000000L) {
		puts("vDSO monotonic clock failed");
		return 1;
	}
	if (clock_gettime(CLOCK_REALTIME, &now) || now.tv_sec <= 0 ||
	    now.tv_nsec < 0 || now.tv_nsec >= 1000000000L) {
		puts("vDSO realtime clock failed");
		return 1;
	}
	linux_vdso_init(no_auxv);
	if (clock_gettime(CLOCK_MONOTONIC, &now) != -1 || errno != EPERM) {
		puts("syscall fallback did not return EPERM");
		return 1;
	}
	puts("vDSO clocks and syscall fallback passed");
	return 0;
}
