/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>

enum { file_create = 2, file_non_directory = 0x40, object_case_insensitive = 0x40,
       file_basic_information = 4 };

typedef NTSTATUS (NTAPI *nt_create_file)(HANDLE *, ACCESS_MASK,
    OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, LARGE_INTEGER *, ULONG, ULONG,
    ULONG, ULONG, void *, ULONG);
typedef NTSTATUS (NTAPI *nt_open_file)(HANDLE *, ACCESS_MASK,
    OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, ULONG, ULONG);
typedef NTSTATUS (NTAPI *nt_file_information)(HANDLE, IO_STATUS_BLOCK *,
    void *, ULONG, FILE_INFORMATION_CLASS);
typedef NTSTATUS (NTAPI *rtl_dos_path)(const WCHAR *, UNICODE_STRING *,
    WCHAR **, void *);
typedef void (NTAPI *rtl_free_string)(UNICODE_STRING *);

struct file_basic_info {
    LARGE_INTEGER creation, access, write, change;
    ULONG attributes;
};

static WCHAR temporary_directory[MAX_PATH], path[MAX_PATH];

static void log_value(const char *label, ULONG value)
{
    static const char digits[] = "0123456789abcdef";
    char line[100];
    DWORD len = 0, written;
    while (*label)
        line[len++] = *label++;
    line[len++] = '=';
    line[len++] = '0';
    line[len++] = 'x';
    for (int shift = 28; shift >= 0; shift -= 4)
        line[len++] = digits[(value >> shift) & 15u];
    line[len++] = '\r';
    line[len++] = '\n';
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), line, len, &written, NULL);
}

void raw_start(void)
{
    static const ULONG sharing = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    nt_create_file create_file = (nt_create_file)GetProcAddress(ntdll, "NtCreateFile");
    nt_open_file open_file = (nt_open_file)GetProcAddress(ntdll, "NtOpenFile");
    nt_file_information query_file = (nt_file_information)GetProcAddress(ntdll, "NtQueryInformationFile");
    nt_file_information set_file = (nt_file_information)GetProcAddress(ntdll, "NtSetInformationFile");
    rtl_dos_path convert_path = (rtl_dos_path)GetProcAddress(ntdll, "RtlDosPathNameToNtPathName_U_WithStatus");
    rtl_free_string free_string = (rtl_free_string)GetProcAddress(ntdll, "RtlFreeUnicodeString");
    DWORD temp_len = GetTempPathW(MAX_PATH, temporary_directory);
    int result = 1;
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES attributes;
    IO_STATUS_BLOCK io;
    HANDLE handle;
    NTSTATUS status;
    struct file_basic_info basic;

    if (!create_file || !open_file || !query_file || !set_file || !convert_path || !free_string ||
        !temp_len || temp_len >= MAX_PATH ||
        !GetTempFileNameW(temporary_directory, L"srm", 0, path) || !DeleteFileW(path)) {
        log_value("setup_win32_error", GetLastError());
        ExitProcess(1);
    }

    status = convert_path(path, &name, NULL, NULL);
    log_value("dos_path", (ULONG)status);
    if (status) ExitProcess(1);

    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &name;
    attributes.Attributes = object_case_insensitive;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    status = create_file(&handle, FILE_GENERIC_WRITE, &attributes, &io, NULL,
        FILE_ATTRIBUTE_READONLY, sharing, file_create, file_non_directory, NULL, 0);
    log_value("create_readonly", (ULONG)status);
    if (status) goto cleanup;
    CloseHandle(handle);
    log_value("attributes_initial", GetFileAttributesW(path));

    status = open_file(&handle, GENERIC_WRITE, &attributes, &io, sharing, file_non_directory);
    log_value("open_data_write_before_clear", (ULONG)status);
    if (!status) CloseHandle(handle);

    status = open_file(&handle, FILE_READ_ATTRIBUTES, &attributes, &io, sharing, file_non_directory);
    log_value("open_read_attributes_only", (ULONG)status);
    if (!status) {
        NTSTATUS query_status = query_file(handle, &io, &basic, sizeof(basic), file_basic_information);
        log_value("query_via_read_attributes_only", (ULONG)query_status);
        basic.creation.QuadPart = 0;
        basic.access.QuadPart = 0;
        basic.write.QuadPart = 0;
        basic.change.QuadPart = 0;
        basic.attributes = FILE_ATTRIBUTE_READONLY;
        status = set_file(handle, &io, &basic, sizeof(basic), file_basic_information);
        log_value("set_via_read_attributes_only", (ULONG)status);
        CloseHandle(handle);
    }

    status = open_file(&handle, FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
        &attributes, &io, sharing, file_non_directory);
    log_value("open_read_write_attributes", (ULONG)status);
    if (!status) {
        NTSTATUS query_status = query_file(handle, &io, &basic, sizeof(basic), file_basic_information);
        log_value("query_via_read_write_attributes", (ULONG)query_status);
        if (!query_status) log_value("attributes_via_read_write_attributes", basic.attributes);

        basic.creation.QuadPart = 0;
        basic.access.QuadPart = 0;
        basic.write.QuadPart = 0;
        basic.change.QuadPart = 0;
        basic.attributes = FILE_ATTRIBUTE_NORMAL;
        status = set_file(handle, &io, &basic, sizeof(basic), file_basic_information);
        log_value("clear_via_read_write_attributes", (ULONG)status);
        CloseHandle(handle);
    }

    log_value("attributes_after_clear_attempt", GetFileAttributesW(path));
    status = open_file(&handle, GENERIC_WRITE, &attributes, &io, sharing, file_non_directory);
    log_value("open_data_write_after_clear_attempt", (ULONG)status);
    if (!status) CloseHandle(handle);
    result = 0;

cleanup:
    free_string(&name);
    if (GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES) {
        SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL);
        if (!DeleteFileW(path)) {
            log_value("cleanup_win32_error", GetLastError());
            result = 1;
        }
    }
    ExitProcess((UINT)result);
}
