/* SPDX-FileCopyrightText: (C) 2026 Gavin John */
/* SPDX-License-Identifier: GPL-3.0-or-later */

#include "../../include/ownership.h"

requires_thread_token(errno_grounds)
int *__errno_location(void);
#define errno (*__errno_location())

int __set_errno_status(int st);
grants_thread_token(errno_grounds)
int close(int fd);

/* CERT ERR30-C: the cleanup call after the diagnosed failure clobbers
 * errno before it is read. */
int stale_after_cleanup(int fd) {
	if (close(fd) < 0) {
		__set_errno_status(5);
		if (errno == 9) /* errno-discipline-expect */
			return -1;
	}
	return 0;
}

/* No call or assignment on this path could have set errno; this trusts
 * leftover/uninitialized errno state from function entry. */
int unset_origin(void) {
	if (errno == 9) /* errno-discipline-expect */
		return -1;
	return 0;
}

/* Two independent capable calls: the second, undiagnosed close(fd2) runs
 * before the read below, even though the comparison diagnoses the first
 * call's (fd1's) own return value. A thread-scoped fact that only tracks
 * presence/absence per family -- with no per-call identity -- cannot tell
 * "the currently pending call was just diagnosed" apart from "some
 * unrelated, already-superseded call was diagnosed while a newer,
 * undiagnosed one is still pending": that is exactly why the
 * Diagnosed-vs-LastCapable identity check stays on CallSlot's own Stmt*
 * comparison rather than moving onto errno_grounds. This fixture is the
 * adversarial case that comparison exists to catch. */
int stale_diagnosis_of_superseded_call(int fd1, int fd2) {
	int r1 = close(fd1);
	int r2 = close(fd2);
	(void)r2;
	if (r1 < 0) {
		if (errno == 9) /* errno-discipline-expect */
			return -1;
	}
	return 0;
}

int open(const char *path, int flags, int mode);
long write(int fd, const void *buf, unsigned long n);

/* `<= 0` lets a write() that transferred nothing, and set no errno, into
 * the branch, so errno there may still be the recovered open()'s. */
int write_short_after_recovered_open(const char *path, const void *buf,
                                     unsigned long n) {
	int fd = open(path, 0, 0);
	if (fd < 0 && errno == 17)
		fd = open(path, 1, 0);
	if (fd < 0)
		return -1;
	if (write(fd, buf, n) <= 0) {
		if (errno == 28) /* errno-discipline-expect */
			return -2;
	}
	return 0;
}

int harmless(void);

/* `fd > 0` also sends a successful open() of descriptor 0 to the errno
 * read, where errno still describes the earlier close(). */
int open_zero_reaches_errno(int old, const char *path) {
	int fd;
	if (close(old) < 0)
		harmless();
	fd = open(path, 0, 0);
	if (fd > 0)
		return fd;
	if (errno == 17) /* errno-discipline-expect */
		return -2;
	return -1;
}

typedef struct stream_ FILE_;
unsigned long fread(void *p, unsigned long size, unsigned long n, FILE_ *f);
int ferror(FILE_ *f);
int stat(const char *path, void *st);

/* ferror(other) says nothing about the last fread(), which read `in`. */
int ferror_of_another_stream(const char *path, FILE_ *in, FILE_ *other,
                             char *buf) {
	char st[64];
	unsigned long n;
	if (stat(path, st) == 0)
		harmless();
	while ((n = fread(buf, 1, 64, in)) > 0)
		harmless();
	if (ferror(other))
		return errno == 5 ? -2 : -1; /* errno-discipline-expect */
	return 0;
}

errno_on_null void *next_item(void *iterator);
int stale_iterator_errno(void *iterator, void (*visit)(void *))
{
	void *entry;
	errno = 0;
	while ((entry = next_item(iterator)))
		visit(entry);
	return errno ? -1 : 0; /* errno-discipline-expect */
}

int nonzero_iterator_errno(void *iterator)
{
	errno = 5;
	if (!next_item(iterator))
		return errno ? -1 : 0; /* errno-discipline-expect */
	return 0;
}
