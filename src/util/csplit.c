/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * csplit(1p): `csplit [-ks] [-f prefix] [-n number] file arg...` --
 * splits `file` into consecutively-numbered pieces at the boundaries
 * named by each `arg`.
 *
 * OPTIONS:
 *  -f prefix   "Name the created files prefix00, prefix01, ...".
 *              Default "xx".
 *  -k          "Leave previously created files intact [on error].  By
 *              default, csplit shall remove created files if an error
 *              occurs."
 *  -n number   "Use number decimal digits ... The default shall be 2."
 *  -s          "Suppress the output of file size messages" (the plain
 *              "%d\n" byte count this utility writes to stdout after
 *              each piece it creates).
 *
 * ARG GRAMMAR implemented:
 *  line_no          "Create a file from the current line up to (but not
 *                    including) the line number line_no."
 *  /regexp/[offset]  "... up to, but not including, the line that
 *                    results from the evaluation of the regular
 *                    expression with offset, if any, applied."
 *  %regexp%[offset]  "Equivalent to /regexp/[offset], except that no
 *                    file shall be created for the selected section."
 *
 * `regexp` is a BRE (Basic Regular Expression -- this project's own
 * src/regex/regex.c, regcomp() with no REG_EXTENDED), the same flavor
 * grep(1p)/sed(1p) default to, compiled fresh from each `arg` operand
 * against the whole file kept in memory (read_all_lines() below) so a
 * later regexp can search forward from wherever the previous split
 * point left off.
 *
 * NOT implemented, refused loudly rather than silently dropped or
 * half-applied: the `{num}` repeat-count operand ("If it follows a
 * rexp type operand, that operand shall be applied num more times") --
 * a real csplit(1p) feature, but this build stops at a diagnostic
 * whenever a `{...}`-shaped arg is seen, rather than guessing how many
 * of the preceding regexp's matches to silently consume.
 *
 * The implicit final piece -- "the current line up to the end of
 * file", after every explicit `arg` has been applied -- is always
 * created, per every real csplit(1p) implementation, even if it is
 * empty.
 *
 * EXIT STATUS: "0 Successful completion." ">0 An error occurred."
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <unistd.h>
#include <regex.h>
#include "util.h"

struct line {
	char *text withtok(heap_allocated);
	size_t len;
};

struct lines {
	struct line *entries withtok(heap_allocated);
	int n;
};

static void free_line(struct line *line consume(heap_allocated))
    __attribute__((nonnull(1)));
static void free_line(struct line *line consume(heap_allocated))
{
	free(line->text);
	line->text = 0;
}

static void free_lines(struct lines *L consume(heap_allocated))
    __attribute__((nonnull(1)));
static void free_lines(struct lines *L consume(heap_allocated))
{
	if (L->entries)
		for (int i = 0; i < L->n; i++) free_line(&L->entries[i]);
	free(L->entries);
	L->entries = 0;
	L->n = 0;
}

static int read_all_lines(FILE *f, struct lines *L out_only)
    __attribute__((nonnull(1, 2)));
static int read_all_lines(FILE *f, struct lines *L out_only)
{
	char *buf = 0;
	size_t cap = 0, alloc = 0;
	int error = 0;

	L->entries = 0;
	L->n = 0;
	for (;;) {
		ssize_t got = getline(&buf, &cap, f);
		size_t bytes;
		char *text;
		if (got < 0) {
			if (ferror(f) || !feof(f)) error = errno ? errno : EIO;
			break;
		}
		if ((size_t)L->n >= alloc) {
			size_t grown;
			struct line *entries;
			if (!__util_array_capacity(alloc, (size_t)L->n, 1, 64,
			                           sizeof *entries, &grown) || grown > INT_MAX) {
				error = EOVERFLOW;
				break;
			}
			entries = __util_reallocarray(L->entries, grown, sizeof *entries);
			if (!entries) { error = errno ? errno : ENOMEM; break; }
			L->entries = entries;
			alloc = grown;
		}
		if (!__util_size_add((size_t)got, 1, &bytes)) {
			error = EOVERFLOW;
			break;
		}
		text = malloc(bytes);
		if (!text) { error = errno ? errno : ENOMEM; break; }
		memcpy(text, buf, bytes);
		L->entries[L->n].text = text;
		L->entries[L->n++].len = (size_t)got;
	}
	free(buf);
	if (error) { errno = error; return -1; }
	return 0;
}

/* Parses "<delim>pattern<delim>[+-]offset" starting at arg[0]==delim;
 * <delim> may appear literally inside pattern as "\<delim>". */
static int extract_delimited(const char *arg, char delim, char *pat, size_t patsz, long *offset)
    __attribute__((nonnull(1, 3, 5)));
static int extract_delimited(const char *arg, char delim, char *pat, size_t patsz, long *offset)
{
	size_t i = 1, o = 0;
	char *end;

	while (arg[i] && arg[i] != delim) {
		if (arg[i] == '\\' && arg[i + 1]) {
			if (o + 1 < patsz) pat[o++] = arg[i + 1];
			i += 2;
			continue;
		}
		if (o + 1 < patsz) pat[o++] = arg[i];
		i++;
	}
	if (arg[i] != delim) return -1; /* unterminated */
	pat[o] = 0;
	i++;
	*offset = 0;
	if (arg[i]) {
		*offset = strtol(arg + i, &end, 10);
		if (*end) return -1;
	}
	return 0;
}

/* Searches lines[from..n) for the first line regexec() matches;
 * returns its index, or -1 if none matched. */
static int find_match(struct lines *L, int from, const char *pattern)
    __attribute__((nonnull(1, 3)));
static int find_match(struct lines *L, int from, const char *pattern)
{
	regex_t re;
	int i, found = -1;

	if (regcomp(&re, pattern, REG_NOSUB) != 0) return -2; /* bad pattern: distinct from "no match" */
	for (i = from; i < L->n; i++) {
		/* regexec() wants a NUL-terminated string; L->entries[i].text already
		 * is one (read_all_lines() copies getline()'s own NUL). */
		if (regexec(&re, L->entries[i].text, 0, 0, 0) == 0) { found = i; break; }
	}
	regfree(&re);
	return found;
}

static int apply_offset(int base, long offset, int maximum, int *result)
    __attribute__((nonnull(4)));
static int apply_offset(int base, long offset, int maximum, int *result)
{
	size_t sum;

	if (base < 0 || maximum < base) return 0;
	if (offset < 0) {
		if (offset < -(long)base) return 0;
		*result = (int)((size_t)base - (size_t)(-offset));
		return 1;
	}
	if (!__util_size_add((size_t)base, (size_t)offset, &sum) ||
	    sum > (size_t)maximum) return 0;
	*result = (int)sum;
	return 1;
}

struct created {
	char **names withtok(heap_allocated) elements_withtok(heap_allocated, n);
	int n, cap;
};

static int remember_created(struct created *c, const char *name)
    __attribute__((nonnull(1)));
static int remember_created(struct created *c, const char *name)
{
	if (c->n >= c->cap) {
		size_t grown;
		int newcap;
		if (!__util_array_capacity((size_t)c->cap, (size_t)c->n, 1, 16,
		    sizeof *c->names, &grown) || grown > INT_MAX) return -1;
		newcap = (int)grown;
		char **nn = __util_reallocarray(c->names, (size_t)newcap, sizeof *nn);
		if (!nn) return -1;
		c->names = nn;
		c->cap = newcap;
	}
	c->names[c->n] = strdup(name);
	if (!c->names[c->n]) return -1;
	c->n++;
	return 0;
}

static void cleanup_created(char **names consume(heap_allocated)
    elements_withtok(heap_allocated, n), int n, int keep)
{
	for (int i = 0; names && i < n; i++) {
		if (!keep) (void)unlink(names[i]);
		free(names[i]);
	}
	free(names);
}

/* Writes lines[from..to) to a new piece file, records it, and reports
 * its size unless -s. Returns 0 on success, -1 on a real I/O error. */
static int write_piece(struct lines *L, int from, int to, const char *prefix, int ndigits, // NOLINT(bugprone-easily-swappable-parameters) -- positional C interface; parameter names distinguish semantic roles
                        int piece_no, int quiet, struct created *created) // NOLINT(bugprone-easily-swappable-parameters) -- positional C interface; parameter names distinguish semantic roles
{
	char name[512];
	FILE *f;
	long size = 0;
	int i, n, error = 0;

	n = snprintf(name, sizeof name, "%s%0*d", prefix, ndigits, piece_no);
	if (n < 0 || (size_t)n >= sizeof name) {
		if (n >= 0) errno = ENAMETOOLONG;
		return -1;
	}
	if (remember_created(created, name) < 0) {
		__util_diagf("csplit: out of memory\n");
		return -1;
	}
	f = fopen(name, "wb");
	if (!f) {
		error = errno ? errno : EIO;
		goto failed;
	}
	for (i = from; i < to; i++) {
		size_t next_size;
		if (!__util_size_add((size_t)size, L->entries[i].len, &next_size) ||
		    next_size > LONG_MAX) {
			error = EFBIG;
			break;
		}
		if (fwrite(L->entries[i].text, 1, L->entries[i].len, f) != L->entries[i].len) {
			error = errno ? errno : EIO;
			break;
		}
		size = (long)next_size;
	}
	if (fclose(f) != 0 && !error) error = errno ? errno : EIO;
	if (error) {
		(void)unlink(name);
		goto failed;
	}
	if (!quiet) printf("%ld\n", size);
	return 0;

failed:
	free(created->names[--created->n]);
	created->names[created->n] = 0;
	__util_diagf("csplit: %s: %s\n", name, strerror(error));
	errno = error;
	return -1;
}

int __util_csplit_main(
	int argc, char **argv elements_withtok(null_terminated, argc))
{
	int i = 1;
	int opt_k = 0, opt_s = 0;
	const char *prefix = "xx";
	int ndigits = 2;
	const char *filename;
	FILE *f;
	int use_stdin;
	struct lines L;
	struct created created;
	int cur = 0, piece = 0;
	int had_error = 0;

	for (; i < argc; i++) {
		char *a = argv[i];
		if (a[0] != '-' || a[1] == 0) break;
		if (!strcmp(a, "--")) { i++; break; }
		if (!strcmp(a, "-k")) { opt_k = 1; continue; }
		if (!strcmp(a, "-s")) { opt_s = 1; continue; }
		if (!strcmp(a, "-f")) {
			if (i + 1 >= argc) { __util_diagf("csplit: -f: option requires an argument\n"); return 1; }
			prefix = argv[++i];
			continue;
		}
		if (!strcmp(a, "-n")) {
			char *end;
			long v;
			if (i + 1 >= argc) { __util_diagf("csplit: -n: option requires an argument\n"); return 1; }
			v = strtol(argv[++i], &end, 10);
			/* Same cast-before-validate hazard as the line_no operand
			 * below: check the un-narrowed `long` against INT_MAX before
			 * ever casting to `int`, so a digit count too large to be a
			 * real `int` is rejected outright rather than silently
			 * wrapping into some small (or negative) value that then
			 * slips past the `ndigits <= 0` check. */
			if (*end || v <= 0 || v > INT_MAX) { __util_diagf("csplit: -n: invalid digit count\n"); return 1; }
			ndigits = (int)v;
			continue;
		}
		__util_diagf("csplit: %s: invalid option\n", a);
		return 1;
	}

	if (i >= argc) { __util_diagf("csplit: missing file operand\n"); return 1; }
	filename = argv[i++];
	if (i >= argc) { __util_diagf("csplit: missing arg operand\n"); return 1; }

	/* use_stdin, not `f != stdin`, decides the fclose()s below -- the
	 * checker can't prove opaque pointers unequal, so a direct
	 * comparison makes the fopen() allocation look conditionally leaked
	 * (same idiom as src/util/join.c's read_all()). */
	use_stdin = strcmp(filename, "-") == 0;
	f = use_stdin ? stdin : fopen(filename, "rb");
	if (!f) {
		int saved = errno;
		__util_diagf("csplit: %s: %s\n", filename, strerror(saved));
		return 1;
	}
	if (read_all_lines(f, &L) < 0) {
		int saved = errno;
		/* The allocation/read failure is primary; close is cleanup only. */
		if (!use_stdin) (void)fclose(f);
		free_lines(&L);
		__util_diagf("csplit: %s: %s\n", filename, strerror(saved));
		return 1;
	}
	if (!use_stdin && fclose(f) != 0) {
		free_lines(&L);
		__util_diagf("csplit: %s: %s\n", filename, strerror(errno));
		return 1;
	}

	memset(&created, 0, sizeof created);

	for (; i < argc; i++) {
		const char *a = argv[i];
		int target;

		if (a[0] == '{') {
			__util_diagf("csplit: %s: the '{num}' repeat operand is not "
			                "implemented -- see src/util/csplit.c\n", a);
			had_error = 1;
			break;
		}
		if (a[0] == '/' || a[0] == '%') {
			char pat[512];
			long offset;
			int m;

			if (extract_delimited(a, a[0], pat, sizeof pat, &offset) < 0) {
				__util_diagf("csplit: %s: unterminated or malformed pattern\n", a);
				had_error = 1;
				break;
			}
			m = find_match(&L, cur, pat);
			if (m == -2) {
				__util_diagf("csplit: %s: invalid regular expression\n", pat);
				had_error = 1;
				break;
			}
			if (m < 0) {
				__util_diagf("csplit: %s: no match\n", pat);
				had_error = 1;
				break;
			}
			if (!apply_offset(m, offset, L.n, &target) || target < cur) {
				__util_diagf("csplit: %s: match plus offset is out of range\n", a);
				had_error = 1;
				break;
			}
			if (a[0] == '/') {
				if (write_piece(&L, cur, target, prefix, ndigits, piece++, opt_s, &created) < 0) {
					had_error = 1;
					break;
				}
			}
			/* '%': "no file shall be created for the selected
			 * section" -- still advances `cur`, no piece number
			 * consumed (piece numbering only counts real files). */
			cur = target;
			continue;
		}
		{
			char *end;
			long lineno, t;
			lineno = strtol(a, &end, 10);
			if (*end || lineno <= 0) {
				__util_diagf("csplit: %s: invalid arg (expected a line number, "
				                "/regexp/[offset], or %%regexp%%[offset])\n", a);
				had_error = 1;
				break;
			}
			/* Validate in `long` BEFORE narrowing to `int`: L.n is an
			 * `int` (bounded well under INT_MAX by read_all_lines()'s own
			 * cap), but `lineno` is a `long`, 64 bits wide on this
			 * project's Linux targets even though `int` stays 32 bits
			 * there. A line number like 4294967301 (2^32+5) is a
			 * perfectly valid `long` -- no strtol() clamp involved at
			 * all -- but truncates to 5 on a naive `(int)lineno`,
			 * silently turning an out-of-range operand into a
			 * plausible-looking small target instead of the "line
			 * number is out of range" diagnostic a real csplit(1p) would
			 * give. Comparing the unnarrowed `t` against `cur`/`L.n`
			 * first (both promoted to `long` for the comparison) means
			 * the cast below only ever runs once t is already known to
			 * fit inside `int`. */
			t = lineno - 1;
			if (t < cur || t > (long)L.n) {
				__util_diagf("csplit: %s: line number is out of range\n", a);
				had_error = 1;
				break;
			}
			target = (int)t;
			if (write_piece(&L, cur, target, prefix, ndigits, piece++, opt_s, &created) < 0) {
				had_error = 1;
				break;
			}
			cur = target;
		}
	}

	if (!had_error) {
		/* The implicit final piece: current line through EOF. */
		if (write_piece(&L, cur, L.n, prefix, ndigits, piece++, opt_s, &created) < 0)
			had_error = 1;
	}

	cleanup_created(created.names, created.n, !had_error || opt_k);

	free_lines(&L);

	return had_error ? 1 : 0;
}
