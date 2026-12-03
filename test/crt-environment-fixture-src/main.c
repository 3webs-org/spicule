/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdlib.h>
#include <string.h>
#include "libc.h"
#include "plat_exit.h"

void __crt_environment_real_start(void *, void *);

static void *original_environment;
static PRTL_USER_PROCESS_PARAMETERS parameters;
static int configured;
static int truncated;

static int ends_with(const UNICODE_STRING *line, const WCHAR *suffix,
                     size_t count)
{
	size_t units = line->Length / sizeof(WCHAR);
	if (!line->Buffer || units <= count || line->Buffer[units - count - 1] != ' ')
		return 0;
	for (size_t i = 0; i < count; ++i)
		if (line->Buffer[units - count + i] != suffix[i])
			return 0;
	return 1;
}

static void prepare_environment(PRTL_USER_PROCESS_PARAMETERS pp, int malformed)
{
	static const WCHAR block[] = L"SPICULE_CRT_FIXTURE=ok\0";
	SYSTEM_BASIC_INFORMATION system;
	PVOID mapping = 0, inaccessible;
	SIZE_T page, bytes;
	ULONG old_protection;
	WCHAR *environment;
	size_t entries = sizeof block / sizeof block[0] - (size_t)malformed;

	if (!NT_SUCCESS(NtQuerySystemInformation(SystemBasicInformation, &system,
	                                         sizeof system, 0)))
		__plat_terminate(1);
	page = system.PageSize;
	if (page < sizeof block || page > SIZE_MAX / 2)
		__plat_terminate(1);
	bytes = 2 * page;
	if (!NT_SUCCESS(NtAllocateVirtualMemory(NtCurrentProcess(), &mapping, 0,
	                                        &bytes, MEM_RESERVE | MEM_COMMIT,
	                                        PAGE_READWRITE)))
		__plat_terminate(1);
	inaccessible = (unsigned char *)mapping + page;
	bytes = page;
	if (!NT_SUCCESS(NtProtectVirtualMemory(NtCurrentProcess(), &inaccessible,
	                                       &bytes, PAGE_NOACCESS, &old_protection)))
		__plat_terminate(1);
	environment = (WCHAR *)((unsigned char *)mapping + page) - entries;
	for (size_t i = 0; i < entries; ++i)
		environment[i] = block[i];

	parameters = pp;
	original_environment = pp->Environment;
	pp->Environment = environment;
	configured = 1;
	truncated = malformed;
}

void _start(void *arg0, void *arg1)
{
	static const WCHAR good[] = L"--accept-boundary";
	static const WCHAR bad[] = L"--reject-truncated";
	PPEB peb = __teb()->ProcessEnvironmentBlock;
	PRTL_USER_PROCESS_PARAMETERS pp = peb ? peb->ProcessParameters : 0;

	/* Only the isolated native check supplies a mode. Ordinary suite runs
	 * take the original startup path with the loader's environment. */
	if (pp) {
		if (ends_with(&pp->CommandLine, good, sizeof good / sizeof good[0] - 1))
			prepare_environment(pp, 0);
		else if (ends_with(&pp->CommandLine, bad, sizeof bad / sizeof bad[0] - 1))
			prepare_environment(pp, 1);
	}
	__crt_environment_real_start(arg0, arg1);
}

int main(void)
{
	const char *value;
	if (!configured)
		return 0;
	parameters->Environment = original_environment;
	if (truncated)
		return 3;
	value = getenv("SPICULE_CRT_FIXTURE");
	return !value || strcmp(value, "ok");
}
