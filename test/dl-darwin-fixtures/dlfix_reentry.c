/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

#include <dlfcn.h>

extern const char *host_reentry_path(void);

static int answer;

__attribute__((constructor)) static void open_dependency(void)
{
	void *handle = dlopen(host_reentry_path(), RTLD_NOW);
	int (*dependency_answer)(void);
	int value;

	if (!handle) return;
	dependency_answer = (int (*)(void))dlsym(handle, "dep_answer");
	value = dependency_answer ? dependency_answer() : 0;
	if (dlclose(handle) == 0) answer = value;
}

int reentry_answer(void) { return answer; }
