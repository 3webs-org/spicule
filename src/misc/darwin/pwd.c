/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * The passwd database for Darwin: src/misc/linux/pwd.c's /etc/passwd
 * reader, plus the logged-in user.
 *
 * On macOS /etc/passwd holds only system accounts; people's accounts live
 * in Directory Services, which is reached through opendirectoryd over XPC
 * from libSystem and has no kernel interface spicule could use. Measured
 * on this machine: uid 501, the logged-in user, has no /etc/passwd line.
 * So when the file has no answer, the process's own account is described
 * from what the kernel and the session do know: the login name the
 * kernel records for the session (__getlogin), the real uid and gid, and
 * $HOME and $SHELL. Any other unlisted account is reported not found, as
 * on any system whose passwd source has no entry for it.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
/* <pwd.h> first, so its public prototypes keep their own names; the
 * Linux file's lookups are then compiled under the __files_ names
 * declared here, and this file's wrappers define the public ones. */
#include <pwd.h>

struct passwd *__files_getpwnam(const char *name);
struct passwd *__files_getpwuid(uid_t uid);
int __files_getpwnam_r(const char *name, struct passwd *pwd, char *buffer,
                       size_t bufsize, struct passwd **result);
int __files_getpwuid_r(uid_t uid, struct passwd *pwd, char *buffer,
                       size_t bufsize, struct passwd **result);

#define getpwnam __files_getpwnam
#define getpwuid __files_getpwuid
#define getpwnam_r __files_getpwnam_r
#define getpwuid_r __files_getpwuid_r
#include "../pwd_posix.inc"
#undef getpwnam
#undef getpwuid
#undef getpwnam_r
#undef getpwuid_r

#include "darwin/kern.h"

#define LOGIN_MAX 256

/* The current user's entry, packed into buffer like a file entry would
 * be. Returns 1 (filled), 0 (no such user here) or ERANGE. */
static int self_entry(const char *want_name, int by_name, uid_t want_uid,
                      struct passwd *pw, char *buffer, size_t bufsize)
	__attribute__((nonnull(4)));
static int self_entry(const char *want_name, int by_name, uid_t want_uid,
                      struct passwd *pw, char *buffer, size_t bufsize)
{
	char login[LOGIN_MAX];
	const char *home, *shell, *strs[3];
	char **dst[3];
	uid_t uid = (uid_t)__k_getuid();
	size_t need = 0, len[3], off = 0;
	int i;

	if (!by_name && want_uid != uid) return 0;
	memset(login, 0, sizeof login);
	if (__k_getlogin(login, sizeof login - 1) < 0 || !login[0]) {
		const char *user = getenv("USER");
		if (!user || !*user) return 0;
		strncpy(login, user, sizeof login - 1);
	}
	if (by_name && strcmp(login, want_name) != 0) return 0;
	home = getenv("HOME");
	shell = getenv("SHELL");
	strs[0] = login;
	strs[1] = home && *home ? home : "/";
	strs[2] = shell && *shell ? shell : "/bin/sh";
	for (i = 0; i < 3; i++) {
		len[i] = strlen(strs[i]) + 1;
		need += len[i];
	}
	if (need > bufsize) return ERANGE;
	dst[0] = &pw->pw_name;
	dst[1] = &pw->pw_dir;
	dst[2] = &pw->pw_shell;
	for (i = 0; i < 3; i++) {
		memcpy(buffer + off, strs[i], len[i]);
		*dst[i] = buffer + off;
		off += len[i];
	}
	pw->pw_uid = uid;
	pw->pw_gid = (gid_t)__k_getgid();
	return 1;
}

static struct passwd self_pw;
static char self_buf[LOGIN_MAX + 2048];

struct passwd *getpwnam(const char *name)
{
	struct passwd *pw;
	int saved_errno = errno;
	if (!name) return 0;
	pw = __files_getpwnam(name);
	if (pw) return pw;
	if (self_entry(name, 1, 0, &self_pw, self_buf, sizeof self_buf) == 1) return &self_pw;
	errno = saved_errno;
	return 0;
}

struct passwd *getpwuid(uid_t uid)
{
	struct passwd *pw;
	int saved_errno = errno;
	pw = __files_getpwuid(uid);
	if (pw) return pw;
	if (self_entry(0, 0, uid, &self_pw, self_buf, sizeof self_buf) == 1) return &self_pw;
	errno = saved_errno;
	return 0;
}

int getpwnam_r(const char *name, struct passwd *pwd, char *buffer,
               size_t bufsize, struct passwd **result)
{
	int r = __files_getpwnam_r(name, pwd, buffer, bufsize, result);
	if (r || *result || !name) return r;
	r = self_entry(name, 1, 0, pwd, buffer, bufsize);
	if (r == ERANGE) return ERANGE;
	if (r == 1) *result = pwd;
	return 0;
}

int getpwuid_r(uid_t uid, struct passwd *pwd, char *buffer,
               size_t bufsize, struct passwd **result)
{
	int r = __files_getpwuid_r(uid, pwd, buffer, bufsize, result);
	if (r || *result) return r;
	r = self_entry(0, 0, uid, pwd, buffer, bufsize);
	if (r == ERANGE) return ERANGE;
	if (r == 1) *result = pwd;
	return 0;
}

// NOLINTEND(misc-include-cleaner)
