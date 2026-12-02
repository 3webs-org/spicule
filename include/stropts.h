/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef _STROPTS_H
#define _STROPTS_H // NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

#include <sys/ioctl.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Historical STREAMS source interface. The ioctl declaration comes from
 * sys/ioctl.h so callers including both headers use the same ABI.
 * _SC_XOPEN_STREAMS reports device availability. */
#define I_NREAD     0x5301
#define I_PUSH      0x5302
#define I_POP       0x5303
#define I_LOOK      0x5304
#define I_FLUSH     0x5305
#define I_SRDOPT    0x5306
#define I_GRDOPT    0x5307
#define I_STR       0x5308
#define I_SETSIG    0x5309
#define I_GETSIG    0x530a
#define I_FIND      0x530b
#define I_LINK      0x530c
#define I_UNLINK    0x530d
#define I_RECVFD    0x530e
#define I_PEEK      0x530f
#define I_FDINSERT  0x5310
#define I_SENDFD    0x5311
#define I_SWROPT    0x5313
#define I_GWROPT    0x5314
#define I_LIST      0x5315
#define I_PLINK     0x5316
#define I_PUNLINK   0x5317
#define I_FLUSHBAND 0x531c
#define I_CKBAND    0x531d
#define I_GETBAND   0x531e
#define I_ATMARK    0x531f
#define I_SETCLTIME 0x5320
#define I_GETCLTIME 0x5321
#define I_CANPUT    0x5322

#define FMNAMESZ 8
#define FLUSHR 1
#define FLUSHW 2
#define FLUSHRW (FLUSHR | FLUSHW)

#define S_INPUT   0x001
#define S_HIPRI   0x002
#define S_OUTPUT  0x004
#define S_MSG     0x008
#define S_ERROR   0x010
#define S_HANGUP  0x020
#define S_RDNORM  0x040
#define S_WRNORM  S_OUTPUT
#define S_RDBAND  0x080
#define S_WRBAND  0x100
#define S_BANDURG 0x200

#define RS_HIPRI  1
#define RNORM     0
#define RMSGD     1
#define RMSGN     2
#define RPROTDAT  4
#define RPROTDIS  8
#define RPROTNORM 16
#define SNDZERO   1
#define ANYMARK   1
#define LASTMARK  2
#define MUXID_ALL (-1)

#define MSG_HIPRI 1
#define MSG_ANY   2
#define MSG_BAND  4
#define MORECTL   1
#define MOREDATA  2

typedef int t_scalar_t;
typedef unsigned int t_uscalar_t;

struct bandinfo {
	unsigned char bi_pri;
	int bi_flag;
};

struct strbuf {
	int maxlen;
	int len;
	char *buf;
};

struct strpeek {
	struct strbuf ctlbuf;
	struct strbuf databuf;
	t_uscalar_t flags;
};

struct strfdinsert {
	struct strbuf ctlbuf;
	struct strbuf databuf;
	t_uscalar_t flags;
	int fildes;
	int offset;
};

struct strioctl {
	int ic_cmd;
	int ic_timout;
	int ic_len;
	char *ic_dp;
};

struct strrecvfd {
	int fd;
	uid_t uid;
	gid_t gid;
};

struct str_mlist {
	char l_name[FMNAMESZ + 1];
};

struct str_list {
	int sl_nmods;
	struct str_mlist *sl_modlist;
};

int fattach(int, const char *);
int fdetach(const char *);
int getmsg(int, struct strbuf *__restrict, struct strbuf *__restrict, int *__restrict);
int getpmsg(int, struct strbuf *__restrict, struct strbuf *__restrict, int *__restrict, int *__restrict);
int isastream(int);
int putmsg(int, const struct strbuf *, const struct strbuf *, int);
int putpmsg(int, const struct strbuf *, const struct strbuf *, int, int);

#ifdef __cplusplus
}
#endif
#endif
