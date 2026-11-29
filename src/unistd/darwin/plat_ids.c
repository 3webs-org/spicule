/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * setres[ug]id()/getres[ug]id() and euidaccess() for Darwin.
 *
 * XNU has no setresuid family. The saved set-user-ID is readable from
 * the process's pcred in sysctl(KERN_PROC_PID) (offsets from the SDK's
 * <sys/sysctl.h> struct kinfo_proc), and setting it independently is not
 * possible: setreuid()/setregid() are the closest primitive, and on Darwin
 * they set the saved ID to the new effective ID, so a request that names
 * any other saved ID is refused with EPERM rather than half-applied.
 * euidaccess() is faccessat(AT_EACCESS), which XNU implements directly.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include "libc.h"
#include "darwin/kern.h"
#include "darwin/abi.h"

#define DW_CTL_KERN 1
#define DW_KERN_PROC 14
#define DW_KERN_PROC_PID 1
#define DW_KINFO_PROC_SIZE 648
#define DW_KINFO_P_RUID 392
#define DW_KINFO_P_SVUID 396
#define DW_KINFO_P_RGID 400
#define DW_KINFO_P_SVGID 404

static int saved_ids(unsigned *svuid, unsigned *svgid)
{
	unsigned char kp[DW_KINFO_PROC_SIZE];
	int mib[4] = { DW_CTL_KERN, DW_KERN_PROC, DW_KERN_PROC_PID, 0 };
	size_t len = sizeof kp;
	mib[3] = __k_getpid();
	memset(kp, 0, sizeof kp);
	if (__darwin_sysctl(mib, 4, kp, &len) < 0) return -1;
	if (len < sizeof kp) { errno = EIO; return -1; }
	if (svuid) memcpy(svuid, kp + DW_KINFO_P_SVUID, sizeof *svuid);
	if (svgid) memcpy(svgid, kp + DW_KINFO_P_SVGID, sizeof *svgid);
	return 0;
}

int getresuid(uid_t *ruid, uid_t *euid, uid_t *suid)
{
	unsigned sv;
	if (saved_ids(&sv, 0) < 0) return -1;
	*ruid = (uid_t)__k_getuid();
	*euid = (uid_t)__k_geteuid();
	*suid = (uid_t)sv;
	return 0;
}

int getresgid(gid_t *rgid, gid_t *egid, gid_t *sgid)
{
	unsigned sv;
	if (saved_ids(0, &sv) < 0) return -1;
	*rgid = (gid_t)__k_getgid();
	*egid = (gid_t)__k_getegid();
	*sgid = (gid_t)sv;
	return 0;
}

int setresuid(uid_t ruid, uid_t euid, uid_t suid)
{
	unsigned want_e = euid == (uid_t)-1 ? __k_geteuid() : (unsigned)euid;
	if (suid != (uid_t)-1 && (unsigned)suid != want_e) {
		unsigned sv;
		if (saved_ids(&sv, 0) < 0) return -1;
		if ((unsigned)suid != sv) { errno = EPERM; return -1; }
	}
	if (__k_setreuid((unsigned)ruid, (unsigned)euid) < 0) return __darwin_fail();
	__ids_creds_cache_invalidate();
	return 0;
}

int setresgid(gid_t rgid, gid_t egid, gid_t sgid)
{
	unsigned want_e = egid == (gid_t)-1 ? __k_getegid() : (unsigned)egid;
	if (sgid != (gid_t)-1 && (unsigned)sgid != want_e) {
		unsigned sv;
		if (saved_ids(0, &sv) < 0) return -1;
		if ((unsigned)sgid != sv) { errno = EPERM; return -1; }
	}
	if (__k_setregid((unsigned)rgid, (unsigned)egid) < 0) return __darwin_fail();
	__ids_creds_cache_invalidate();
	return 0;
}

int euidaccess(const char *path, int mode)
{
	return __k_faccessat(DW_AT_FDCWD, path, mode, DW_AT_EACCESS) < 0 ? __darwin_fail() : 0;
}

int eaccess(const char *path, int mode) { return euidaccess(path, mode); }

// NOLINTEND(misc-include-cleaner)
