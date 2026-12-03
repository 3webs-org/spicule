/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include <windows.h>
#include <stdio.h>

typedef LONG (WINAPI *create_thread_fn)(HANDLE *, ACCESS_MASK, void *, HANDLE,
    DWORD (WINAPI *)(void *), void *, ULONG, ULONG_PTR, SIZE_T, SIZE_T, void *);
typedef LONG (WINAPI *query_thread_fn)(HANDLE, unsigned, void *, ULONG, ULONG *);

struct thread_basic {
    LONG status;
    void *teb;
    HANDLE process_id, thread_id;
    ULONG_PTR affinity;
    LONG priority, base_priority;
};

struct stack_observation {
    LONG query_status;
    ULONG_PTR low_commit, low_reservation, high;
    ULONG initial_state, below_commit_protection, below_commit_state;
};

static query_thread_fn query_thread;

static DWORD WINAPI done(void *arg)
{
    (void)arg;
    return 0;
}

static DWORD observe(HANDLE thread, struct stack_observation *obs)
{
    struct thread_basic info;
    MEMORY_BASIC_INFORMATION mem;
    void **tib;

    obs->query_status = query_thread(thread, 0, &info, sizeof(info), NULL);
    if (obs->query_status < 0 || !info.teb) return 1;
    tib = info.teb;
    obs->high = (ULONG_PTR)tib[1];
    obs->low_commit = (ULONG_PTR)tib[2];
    if (!obs->high || !obs->low_commit) return 2;
    if (!VirtualQuery((void *)(obs->high - 1), &mem, sizeof(mem))) return 3;
    obs->initial_state = mem.State;
    obs->low_reservation = (ULONG_PTR)mem.AllocationBase;
    if (obs->low_commit != 0 &&
        VirtualQuery((void *)(obs->low_commit - 1), &mem, sizeof(mem))) {
        obs->below_commit_protection = mem.Protect;
        obs->below_commit_state = mem.State;
    }
    return 0;
}

int main(void)
{
    static const struct { SIZE_T commit, reserve; } sizes[] = {
        {0, 0}, {0, 0x8000}, {0x1000, 0x8000}, {0x4000, 0x10000},
        {0x4000, 0x30000}, {0x8000, 0x8001}, {0x8001, 0x8002},
        {0x100001, 0x100002}, {0x100fff, 0x101000},
        {1, 1}, {0x1000, 0x1000}, {0x1001, 0x1001},
        {0x4000, 0x4000}, {0xfe000, 0xfe000}, {0xfe000, 0x100000},
        {0x100000, 0x100000}, {0x100000, 0},
        {0xff000, 0x100000}, {0xfd000, 0x100000}, {0xfc000, 0x100000},
        {0x10000, 0x101000}, {0x10000, 0x110000}, {0x10000, 0x201000},
        {0x101000, 0x102000}, {0x101000, 0x110000}, {0x101000, 0x201000},
        {0x101000, 0}, {0x101000, 0x100000}, {0x101000, 0x101000},
        {0x111000, 0x101000}, {0x110000, 0x110000},
    };
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    const IMAGE_DOS_HEADER *dos = (const void *)GetModuleHandleW(NULL);
    const IMAGE_NT_HEADERS *nt = (const void *)((const char *)dos + dos->e_lfanew);
    create_thread_fn create_thread;
    unsigned i;

    if (!ntdll) return 1;
    printf("image-commit=%lu image-reserve=%lu\n",
           (unsigned long)nt->OptionalHeader.SizeOfStackCommit,
           (unsigned long)nt->OptionalHeader.SizeOfStackReserve);
    create_thread = (create_thread_fn)GetProcAddress(ntdll, "NtCreateThreadEx");
    query_thread = (query_thread_fn)GetProcAddress(ntdll, "NtQueryInformationThread");
    if (!create_thread || !query_thread) return 1;
    for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        struct stack_observation obs = {0};
        DWORD code = 0;
        HANDLE thread;
        LONG st = create_thread(&thread, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(),
                                done, NULL, 1, 0, sizes[i].commit, sizes[i].reserve, NULL);
        printf("request-commit=%lx request-reserve=%lx status=%08lx",
               (unsigned long)sizes[i].commit, (unsigned long)sizes[i].reserve, (unsigned long)st);
        if (st < 0) { puts(""); continue; }
        DWORD observed = observe(thread, &obs);
        if (ResumeThread(thread) == (DWORD)-1 ||
            WaitForSingleObject(thread, 10000) != WAIT_OBJECT_0 ||
            !GetExitCodeThread(thread, &code)) return 1;
        CloseHandle(thread);
        if (observed || code || obs.high < obs.low_reservation || obs.high < obs.low_commit) {
            printf(" observation=%lu query=%08lx thread-exit=%lu\n",
                   (unsigned long)observed, (unsigned long)obs.query_status, (unsigned long)code);
            continue;
        }
        printf(" commit=%lu reserve=%lu state=%lx below-commit=%lx/%lx\n",
               (unsigned long)(obs.high - obs.low_commit),
               (unsigned long)(obs.high - obs.low_reservation),
               (unsigned long)obs.initial_state,
               (unsigned long)obs.below_commit_state,
               (unsigned long)obs.below_commit_protection);
    }
    return 0;
}
