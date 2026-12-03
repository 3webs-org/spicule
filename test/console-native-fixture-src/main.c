/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/select.h>
#include <time.h>
#include <unistd.h>
#include "libc.h"
#include "kernel32.h"

#define DIAG_CTRL_BREAK 1
#define DIAG_ENABLE_PROCESSED_INPUT 1
#define DIAG_ENABLE_LINE_INPUT 2
#define DIAG_KEY_EVENT 1
#define DIAG_STDIN ((DWORD)-10)
#define DIAG_VK_RETURN 13

struct key_event {
	BOOL down;
	USHORT repeat_count;
	USHORT virtual_key;
	USHORT scan_code;
	WCHAR character;
	DWORD control_state;
};
struct input_record {
	USHORT type;
	struct key_event key;
};
typedef char input_record_is_twenty_bytes[sizeof(struct input_record) == 20 ? 1 : -1];

static DWORD (NTAPI *console_process_list)(DWORD *, DWORD);
static BOOL (NTAPI *generate_console_ctrl_event)(DWORD, DWORD);
static HANDLE (NTAPI *get_std_handle)(DWORD);
static BOOL (NTAPI *get_console_mode)(HANDLE, DWORD *);
static BOOL (NTAPI *set_console_mode)(HANDLE, DWORD);
static BOOL (NTAPI *flush_console_input)(HANDLE);
static BOOL (NTAPI *write_console_input)(HANDLE, const struct input_record *, DWORD, DWORD *);
static DWORD (NTAPI *get_last_error)(void);

static void *kernel_proc(void *kernel32, const char *name)
{
	ANSI_STRING symbol;
	void *proc = NULL;

	symbol.Buffer = (char *)name;
	symbol.Length = symbol.MaximumLength = (USHORT)strlen(name);
	if (!NT_SUCCESS(LdrGetProcedureAddress(kernel32, &symbol, 0, &proc))) return NULL;
	return proc;
}

static int bind_console_functions(void)
{
	UNICODE_STRING dllname;
	void *kernel32;

	RtlInitUnicodeString(&dllname, L"kernel32.dll");
	if (!NT_SUCCESS(LdrLoadDll(NULL, NULL, &dllname, &kernel32))) return -1;
	console_process_list = kernel_proc(kernel32, "GetConsoleProcessList");
	generate_console_ctrl_event = kernel_proc(kernel32, "GenerateConsoleCtrlEvent");
	get_std_handle = kernel_proc(kernel32, "GetStdHandle");
	get_console_mode = kernel_proc(kernel32, "GetConsoleMode");
	set_console_mode = kernel_proc(kernel32, "SetConsoleMode");
	flush_console_input = kernel_proc(kernel32, "FlushConsoleInputBuffer");
	write_console_input = kernel_proc(kernel32, "WriteConsoleInputW");
	get_last_error = kernel_proc(kernel32, "GetLastError");
	return console_process_list && generate_console_ctrl_event &&
	       get_std_handle && get_console_mode && set_console_mode &&
	       flush_console_input && write_console_input && get_last_error ? 0 : -1;
}

static __thread volatile sig_atomic_t interrupts;

static void record_interrupt(int sig)
{
	(void)sig;
	interrupts++;
}

struct sender {
	HANDLE input;
	int canonical;
	DWORD generate_error;
	DWORD key_error;
};

static long long elapsed_ms(const struct timespec *start, const struct timespec *end)
{
	return (end->tv_sec - start->tv_sec) * 1000LL +
	       (end->tv_nsec - start->tv_nsec) / 1000000;
}

static void *send_control_event(void *opaque)
{
	struct sender *sender = opaque;
	struct timespec before = {0, 300000000}, before_key = {1, 0};
	sigset_t blocked;

	/* Only the main application thread should be eligible to claim SIGINT. */
	if (sigemptyset(&blocked) || sigaddset(&blocked, SIGINT) ||
	    pthread_sigmask(SIG_BLOCK, &blocked, NULL)) {
		sender->generate_error = 1;
		return NULL;
	}
	nanosleep(&before, NULL);
	if (!generate_console_ctrl_event(DIAG_CTRL_BREAK, 0))
		sender->generate_error = get_last_error() ? get_last_error() : 1;

	if (sender->canonical) {
		struct input_record input[] = {
			{.type = DIAG_KEY_EVENT, .key = {TRUE, 1, 'X', 0, L'x', 0}},
			{.type = DIAG_KEY_EVENT, .key = {TRUE, 1, DIAG_VK_RETURN, 0, L'\r', 0}},
		};
		DWORD written = 0;

		/* A real console line ends the read if the interrupt did not. */
		nanosleep(&before_key, NULL);
		if (!write_console_input(sender->input, input, 2, &written) || written != 2)
			sender->key_error = get_last_error() ? get_last_error() : 1;
	}
	return NULL;
}

int main(int argc, char **argv)
{
	struct sigaction action = {0};
	struct timespec start, end;
	struct timeval timeout = {4, 0}, poll = {0, 0};
	struct sender sender = {0};
	DWORD processes[2], count, mode;
	pthread_t thread;
	int result, wait_result, error, handled_before_drain, drain_error;
	int status = 1;
	char buffer[32] = {0};
	FILE *log;

	if (argc != 3 || (strcmp(argv[1], "select") && strcmp(argv[1], "canonical"))) return 2;
	sender.canonical = !strcmp(argv[1], "canonical");
	log = fopen(argv[2], "w");
	if (!log) return 2;
	setvbuf(log, NULL, _IONBF, 0);
	if (bind_console_functions()) {
		fprintf(log, "SKIP console API unavailable\n");
		status = 77;
		goto out;
	}

	count = console_process_list(processes, 2);
	if (count != 1 || processes[0] != (DWORD)getpid()) {
		fprintf(log, "SKIP process does not own an isolated console (attached=%lu)\n", (unsigned long)count);
		status = 77;
		goto out;
	}
	sender.input = get_std_handle(DIAG_STDIN);
	if (!get_console_mode(sender.input, &mode) ||
	    !set_console_mode(sender.input, mode | DIAG_ENABLE_LINE_INPUT | DIAG_ENABLE_PROCESSED_INPUT) ||
	    !flush_console_input(sender.input)) {
		fprintf(log, "SKIP console does not supply canonical stdin (winerror=%lu)\n",
		        (unsigned long)get_last_error());
		status = 77;
		goto out;
	}

	action.sa_handler = record_interrupt;
	if (sigemptyset(&action.sa_mask) || sigaction(SIGINT, &action, NULL)) goto out;
	if (clock_gettime(CLOCK_MONOTONIC, &start) || pthread_create(&thread, NULL, send_control_event, &sender))
		goto out;
	fprintf(log, "waiting mode=%s isatty=%d\n", argv[1], isatty(STDIN_FILENO));

	errno = 0;
	if (sender.canonical) result = (int)read(STDIN_FILENO, buffer, sizeof(buffer));
	else result = select(0, NULL, NULL, NULL, &timeout);
	wait_result = result;
	error = errno;
	handled_before_drain = interrupts;
	if (clock_gettime(CLOCK_MONOTONIC, &end)) goto out;
	fprintf(log, "wait_result=%d errno=%d elapsed_ms=%lld caller_handlers=%d first_byte=%u\n",
	        result, error, elapsed_ms(&start, &end), handled_before_drain,
	        (unsigned char)buffer[0]);

	/* Reveal a queued interrupt after a canonical read returns. */
	errno = 0;
	result = select(0, NULL, NULL, NULL, &poll);
	drain_error = errno;
	fprintf(log, "drain_result=%d errno=%d caller_handlers=%d\n", result, drain_error, interrupts);
	if (pthread_join(thread, NULL)) goto out;
	fprintf(log, "generate_error=%lu key_error=%lu\n",
	        (unsigned long)sender.generate_error, (unsigned long)sender.key_error);
	if (sender.generate_error || sender.key_error) goto out;

	/* Canonical input is still read by the native line editor. The
	 * wait after the line arrives must consume the pending interrupt. */
	if (sender.canonical) {
		if (wait_result > 0 && buffer[0] == 'x' && !handled_before_drain &&
		    result == -1 && drain_error == EINTR && interrupts == 1)
			status = 0;
	} else if (wait_result == -1 && error == EINTR && handled_before_drain == 1 &&
		   result == 0 && interrupts == 1) {
		status = 0;
	}
out:
	fclose(log);
	return status;
}
