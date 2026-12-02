/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

#include "../../include/ownership.h"

typedef __SIZE_TYPE__ size_t;

typedef struct {
  size_t re_nsub;
  void *__opaque;
} regex_t;

typedef struct {
  long rm_so, rm_eo;
} regmatch_t;

int regcomp(regex_t *preg construct(regex_compiled), const char *, int);
int regexec(const regex_t *preg handle(regex_compiled), const char *, size_t,
            regmatch_t *, int);
void regfree(regex_t *preg destroy(regex_compiled));

/* A genuinely never-compiled, on-stack regex_t -- real, checkable
 * evidence (see construct-safe.c's own comment on why a borrowed
 * pointer is trusted instead, and construct-unsafe.c's
 * use_uninitialized for the identical shape on mutex_t). */
void match_never_compiled(void) {
  regex_t re;
  regexec(&re, "aab", 0, 0, 0); /* ownership-expect: regex-uninitialized */
}

/* Recompiling the same regex_t without freeing the first compilation is
 * the loop-shaped version of the real leak this coverage exists for --
 * a caller that forgets regfree() and comes back around to regcomp()
 * again on the same object. */
void recompile_without_free(void) {
  regex_t re;
  if (regcomp(&re, "a*b", 0) == 0)
    regcomp(&re, "c*d", 0); /* ownership-expect: regex-recompiled */
} /* ownership-expect: construct-leak (the second compilation is never freed either) */

/* Matching against a freed regex_t. */
void match_after_free(void) {
  regex_t re;
  if (regcomp(&re, "a*b", 0) != 0)
    return;
  regfree(&re);
  regexec(&re, "aab", 0, 0, 0); /* ownership-expect: regex-use-after-free */
}

/* Freeing the same regex_t twice. */
void free_twice(void) {
  regex_t re;
  if (regcomp(&re, "a*b", 0) != 0)
    return;
  regfree(&re);
  regfree(&re); /* ownership-expect: regex-double-free */
}

/* A compiled regex_t is an obligation like an allocation: its storage
 * going out of scope while it is still compiled leaks what regcomp
 * built. */
void compile_and_drop(void) {
  regex_t re;
  if (regcomp(&re, "a*b", 0) != 0)
    return;
} /* ownership-expect: construct-leak */

struct parsed_address {
  regex_t re;
  int have_re;
};

static int parse_address(struct parsed_address *a, int ok) {
  if (regcomp(&a->re, "a*b", 0) != 0)
    return -1;
  a->have_re = 1;
  return ok ? 1 : -1;
}

/* src/util/sed.c's old parse_script(): the helper compiled into the
 * caller's local and then reported failure, and the caller returned
 * without regfree(). */
void parse_then_drop(int ok) {
  struct parsed_address a;
  if (parse_address(&a, ok) < 0)
    return; /* ownership-expect: construct-leak */
  regfree(&a.re);
}
