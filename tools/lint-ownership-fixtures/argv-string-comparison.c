/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

#include "capability-dialect-fixture.h"

int dialect_compare_strings(const char *left withtok(dialect_terminated),
                            const char *right withtok(dialect_terminated));

static const struct option_name {
	const char *name;
	int value;
} options[] = {
	{ "TERM", 1 },
	{ "KILL", 2 },
};

/* The CLI borrows an in-bounds argument into a local, then compares it
 * to an indexed literal-table member. Both operands need string tokens. */
int compare_argv_option(int argc,
                        char **argv elements_withtok(dialect_terminated, argc))
{
	for (int i = 1; i < argc; i++) {
		const char *argument = argv[i];
		for (unsigned n = 0; n < sizeof options / sizeof options[0]; n++)
			if (!dialect_compare_strings(argument, options[n].name))
				return options[n].value;
	}
	return 0;
}

int compare_argv_sentinel(int argc,
                          char **argv elements_withtok(dialect_terminated, argc))
{
	const char *argument = argv[argc]; /* ownership-expect: out-of-bounds; ownership-expect-reason: dereference extent is not proven sufficient */
	return dialect_compare_strings(argument, options[0].name); /* ownership-expect: missing-string; ownership-expect-reason: required ownership capability token is not held */
}
