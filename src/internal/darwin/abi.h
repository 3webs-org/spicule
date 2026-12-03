/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin's own values for the constants and structures the Darwin
 * backend hands to libsystem_kernel. spicule's public headers carry
 * Linux's numbering, so every value that crosses the seam is translated
 * through these DW_* names. Values are from the macOS SDK headers
 * (<sys/fcntl.h>, <sys/mman.h>, <sys/signal.h>, <sys/stat.h>, ...),
 * which are the same for arm64 and x86_64 unless noted.
 */
#ifndef SPICULE_DARWIN_ABI_H
#define SPICULE_DARWIN_ABI_H

#include <stdint.h>

#define DW_SEEK_SET 0
#define DW_SEEK_CUR 1
#define DW_SEEK_END 2

/* setpriority(2) selector */
#define DW_PRIO_PROCESS 0

#define DW_F_DUPFD 0
#define DW_F_GETFD 1
#define DW_F_SETFD 2
#define DW_F_GETFL 3
#define DW_F_SETFL 4
#define DW_F_GETLK 7
#define DW_F_SETLK 8
#define DW_F_SETLKW 9
#define DW_F_FULLFSYNC 51
#define DW_F_DUPFD_CLOEXEC 67
#define DW_F_GETPATH 50
#define DW_FD_CLOEXEC 1

#define DW_O_RDONLY 0x0000
#define DW_O_WRONLY 0x0001
#define DW_O_RDWR 0x0002
#define DW_O_ACCMODE 0x0003
#define DW_O_NONBLOCK 0x00000004
#define DW_O_APPEND 0x00000008
#define DW_O_SYNC 0x00000080
#define DW_O_NOFOLLOW 0x00000100
#define DW_O_CREAT 0x00000200
#define DW_O_TRUNC 0x00000400
#define DW_O_EXCL 0x00000800
#define DW_O_NOCTTY 0x00020000
#define DW_O_DIRECTORY 0x00100000
#define DW_O_DSYNC 0x00400000
#define DW_O_CLOEXEC 0x01000000

#define DW_AT_FDCWD (-2)
#define DW_AT_SYMLINK_NOFOLLOW 0x0020
#define DW_AT_REMOVEDIR 0x0080
#define DW_AT_SYMLINK_FOLLOW 0x0040
#define DW_AT_EACCESS 0x0010

#define DW_PROT_NONE 0x00
#define DW_PROT_READ 0x01
#define DW_PROT_WRITE 0x02
#define DW_PROT_EXEC 0x04

#define DW_MAP_SHARED 0x0001
#define DW_MAP_PRIVATE 0x0002
#define DW_MAP_FIXED 0x0010
#define DW_MAP_NORESERVE 0x0040
#define DW_MAP_ANON 0x1000
#define DW_MAP_FAILED ((void *)-1)

#define DW_MADV_DONTNEED 4
#define DW_MADV_FREE 5

#define DW_MS_ASYNC 0x0001
#define DW_MS_INVALIDATE 0x0002
#define DW_MS_SYNC 0x0010

#define DW_S_IFMT 0170000
#define DW_S_IFIFO 0010000
#define DW_S_IFCHR 0020000
#define DW_S_IFDIR 0040000
#define DW_S_IFBLK 0060000
#define DW_S_IFREG 0100000
#define DW_S_IFLNK 0120000
#define DW_S_IFSOCK 0140000

#define DW_MAXPATHLEN 1024

/* struct statfs with 64-bit inodes (<sys/mount.h>): 2168 bytes. */
struct dw_statfs {
	unsigned int f_bsize;
	int f_iosize;
	unsigned long long f_blocks;
	unsigned long long f_bfree;
	unsigned long long f_bavail;
	unsigned long long f_files;
	unsigned long long f_ffree;
	int f_fsid[2];
	unsigned int f_owner;
	unsigned int f_type;
	unsigned int f_flags;
	unsigned int f_fssubtype;
	char f_fstypename[16];
	char f_mntonname[1024];
	char f_mntfromname[1024];
	unsigned int f_flags_ext;
	unsigned int f_reserved[7];
};
#define DW_MNT_RDONLY 0x00000001
#define DW_MNT_NOSUID 0x00000008

#define DW_UTIME_NOW (-1L)
#define DW_UTIME_OMIT (-2L)

/* <sys/fcntl.h> struct flock: offsets first, unlike Linux. */
struct dw_flock {
	long long l_start;
	long long l_len;
	int l_pid;
	short l_type;
	short l_whence;
};
#define DW_F_RDLCK 1
#define DW_F_UNLCK 2
#define DW_F_WRLCK 3
#define DW_F_PREALLOCATE 42
#define DW_F_ALLOCATEALL 0x00000004
#define DW_F_PEOFPOSMODE 3

struct dw_fstore {
	unsigned int fst_flags;
	int fst_posmode;
	long long fst_offset;
	long long fst_length;
	long long fst_bytesalloc;
};

/* <sys/ttycom.h>, <sys/filio.h> */
#define DW_TIOCGETA 0x40487413UL
#define DW_TIOCSETA 0x80487414UL
#define DW_TIOCSETAW 0x80487415UL
#define DW_TIOCSETAF 0x80487416UL
#define DW_TIOCFLUSH 0x80047410UL
#define DW_TIOCDRAIN 0x2000745eUL
#define DW_TIOCSTOP 0x2000746fUL
#define DW_TIOCSTART 0x2000746eUL
#define DW_TIOCSBRK 0x2000747bUL
#define DW_TIOCCBRK 0x2000747aUL
#define DW_TIOCGWINSZ 0x40087468UL
#define DW_TIOCSWINSZ 0x80087467UL
#define DW_TIOCGPGRP 0x40047477UL
#define DW_TIOCGSID  0x40047463UL
#define DW_TIOCSCTTY 0x20007461UL
#define DW_TIOCPTYGRANT 0x20007454UL
#define DW_TIOCPTYGNAME 0x40807453UL
#define DW_TIOCPTYUNLK 0x20007452UL
#define DW_FIONREAD 0x4004667fUL
#define DW_FREAD 0x0001
#define DW_FWRITE 0x0002
#define DW_NCCS 20
#define DW_IXON 0x200
#define DW_IXOFF 0x400

/* <sys/termios.h> struct termios: tcflag_t and speed_t are unsigned long. */
struct dw_termios {
	unsigned long c_iflag;
	unsigned long c_oflag;
	unsigned long c_cflag;
	unsigned long c_lflag;
	unsigned char c_cc[DW_NCCS];
	unsigned long c_ispeed;
	unsigned long c_ospeed;
};

#define DW_POLLIN 0x0001
#define DW_POLLPRI 0x0002
#define DW_POLLOUT 0x0004
#define DW_POLLRDNORM 0x0040
#define DW_POLLWRNORM DW_POLLOUT
#define DW_POLLRDBAND 0x0080
#define DW_POLLWRBAND 0x0100
#define DW_POLLERR 0x0008
#define DW_POLLHUP 0x0010
#define DW_POLLNVAL 0x0020

struct dw_pollfd {
	int fd;
	short events;
	short revents;
};

/* <sys/signal.h> */
#define DW_SIGHUP 1
#define DW_SIGINT 2
#define DW_SIGQUIT 3
#define DW_SIGILL 4
#define DW_SIGTRAP 5
#define DW_SIGABRT 6
#define DW_SIGEMT 7
#define DW_SIGFPE 8
#define DW_SIGKILL 9
#define DW_SIGBUS 10
#define DW_SIGSEGV 11
#define DW_SIGSYS 12
#define DW_SIGPIPE 13
#define DW_SIGALRM 14
#define DW_SIGTERM 15
#define DW_SIGURG 16
#define DW_SIGSTOP 17
#define DW_SIGTSTP 18
#define DW_SIGCONT 19
#define DW_SIGCHLD 20
#define DW_SIGTTIN 21
#define DW_SIGTTOU 22
#define DW_SIGIO 23
#define DW_SIGXCPU 24
#define DW_SIGXFSZ 25
#define DW_SIGVTALRM 26
#define DW_SIGPROF 27
#define DW_SIGWINCH 28
#define DW_SIGINFO 29
#define DW_SIGUSR1 30
#define DW_SIGUSR2 31
#define DW_NSIG 32

#define DW_SA_ONSTACK 0x0001
#define DW_SA_RESTART 0x0002
#define DW_SA_RESETHAND 0x0004
#define DW_SA_NOCLDSTOP 0x0008
#define DW_SA_NODEFER 0x0010
#define DW_SA_NOCLDWAIT 0x0020
#define DW_SA_SIGINFO 0x0040

#define DW_SIG_BLOCK 1
#define DW_SIG_UNBLOCK 2
#define DW_SIG_SETMASK 3

#define DW_SIG_DFL 0u
#define DW_SIG_IGN 1u

#define DW_SI_USER 0x10001
#define DW_SI_QUEUE 0x10002
#define DW_SI_TIMER 0x10003
#define DW_SI_ASYNCIO 0x10004
#define DW_SI_MESGQ 0x10005

#define DW_ILL_ILLOPC 1
#define DW_ILL_ILLTRP 2
#define DW_ILL_PRVOPC 3
#define DW_ILL_ILLOPN 4
#define DW_ILL_ILLADR 5
#define DW_ILL_PRVREG 6
#define DW_ILL_COPROC 7
#define DW_ILL_BADSTK 8

#define DW_FPE_FLTDIV 1
#define DW_FPE_FLTOVF 2
#define DW_FPE_FLTUND 3
#define DW_FPE_FLTRES 4
#define DW_FPE_FLTINV 5
#define DW_FPE_FLTSUB 6
#define DW_FPE_INTDIV 7
#define DW_FPE_INTOVF 8

union dw_sigval {
	int dsival_int;
	void *dsival_ptr;
};

struct dw_siginfo {
	int dsi_signo;
	int dsi_errno;
	int dsi_code;
	int dsi_pid;
	unsigned int dsi_uid;
	int dsi_status;
	void *dsi_addr;
	union dw_sigval dsi_value;
	long dsi_band;
	unsigned long pad[7];
};

/* What ___sigaction() takes: the handler plus the trampoline the kernel
 * enters it through (<sys/signal.h> struct __sigaction). */
/* The kernel signal action slot holds a handler or a disposition code. */
union dw_sigaction_handler {
	void (*function)(int);
	uintptr_t disposition;
};

_Static_assert(sizeof(union dw_sigaction_handler) == sizeof(void (*)(int)),
               "Darwin signal action handler is one pointer-sized slot");

struct dw_sigaction_in {
	union dw_sigaction_handler handler;
	void (*tramp)(void *, int, int, struct dw_siginfo *, void *, unsigned long);
	unsigned int mask;
	int flags;
};

/* What it hands back (<sys/signal.h> struct sigaction). */
struct dw_sigaction_out {
	union dw_sigaction_handler handler;
	unsigned int mask;
	int flags;
};

struct dw_stack {
	void *ss_sp;
	unsigned long ss_size;
	int ss_flags;
};
#define DW_SS_ONSTACK 0x0001
#define DW_SS_DISABLE 0x0004

/* <sys/event.h> */
struct dw_kevent {
	uintptr_t ident;
	short filter;
	unsigned short flags;
	unsigned int fflags;
	intptr_t data;
	void *udata;
};
#define DW_EVFILT_USER (-10)
#define DW_EV_ADD 0x0001
#define DW_EV_CLEAR 0x0020
#define DW_NOTE_TRIGGER 0x01000000u

struct dw_timeval {
	long long tv_sec;
	int tv_usec;
};

struct dw_itimerval {
	struct dw_timeval it_interval;
	struct dw_timeval it_value;
};

struct dw_timespec {
	long long tv_sec;
	long tv_nsec;
};

/* struct stat with 64-bit inodes: the only layout on arm64, and the
 * $INODE64 one on x86_64. */
struct dw_stat {
	int st_dev;
	unsigned short st_mode;
	unsigned short st_nlink;
	unsigned long long st_ino;
	unsigned int st_uid;
	unsigned int st_gid;
	int st_rdev;
	struct dw_timespec st_atimespec;
	struct dw_timespec st_mtimespec;
	struct dw_timespec st_ctimespec;
	struct dw_timespec st_birthtimespec;
	long long st_size;
	long long st_blocks;
	int st_blksize;
	unsigned int st_flags;
	unsigned int st_gen;
	int st_lspare;
	long long st_qspare[2];
};

#endif
