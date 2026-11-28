/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * XSI shared memory, message queues and semaphores for Darwin, the
 * counterpart of src/ipc/linux/plat_sysvipc.c.
 *
 * XNU implements all three. Flag values (IPC_*, SHM_*, SEM_UNDO,
 * MSG_NOERROR) and struct sembuf match spicule's; semctl()'s command
 * numbers do not, and the *_ds structures are Darwin's own, declared
 * under #pragma pack(4) in the SDK. They are read and written here
 * through byte offsets measured from the SDK headers (ipc_perm 24
 * bytes, shmid_ds 76, msqid_ds 116, semid_ds 72) rather than redeclared,
 * so no compiler's idea of their alignment can creep in.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include <errno.h>
#include <stdarg.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include "unsafe_pointer.h"
#include "darwin/kern.h"

#define DW_SHMID_DS_SIZE 76
#define DW_MSQID_DS_SIZE 116
#define DW_SEMID_DS_SIZE 72

#define DW_GETNCNT 3
#define DW_GETPID 4
#define DW_GETVAL 5
#define DW_GETALL 6
#define DW_GETZCNT 7
#define DW_SETVAL 8
#define DW_SETALL 9

static void put32(unsigned char *b, size_t off, unsigned v) { memcpy(b + off, &v, sizeof v); }
static void put16(unsigned char *b, size_t off, unsigned short v) { memcpy(b + off, &v, sizeof v); }
static unsigned get32(const unsigned char *b, size_t off) { unsigned v; memcpy(&v, b + off, sizeof v); return v; }
static unsigned short get16(const unsigned char *b, size_t off) { unsigned short v; memcpy(&v, b + off, sizeof v); return v; }
static long long get64(const unsigned char *b, size_t off) { long long v; memcpy(&v, b + off, sizeof v); return v; }

/* struct ipc_perm: uid 0, gid 4, cuid 8, cgid 12, mode 16 (u16). */
static void perm_from_darwin(struct ipc_perm *u, const unsigned char *k)
{
	u->uid = (uid_t)get32(k, 0);
	u->gid = (gid_t)get32(k, 4);
	u->cuid = (uid_t)get32(k, 8);
	u->cgid = (gid_t)get32(k, 12);
	u->mode = (mode_t)get16(k, 16);
}

static void perm_to_darwin(unsigned char *k, const struct ipc_perm *u)
{
	put32(k, 0, (unsigned)u->uid);
	put32(k, 4, (unsigned)u->gid);
	put16(k, 16, (unsigned short)u->mode);
}

int shmget(key_t key, size_t size, int shmflg)
{
	int r = __k_shmget((int)key, size, shmflg);
	return r < 0 ? __darwin_fail() : r;
}

void *shmat(int shmid, const void *shmaddr, int shmflg)
{
	void *p = __k_shmat(shmid, shmaddr, shmflg);
	if (p == (void *)-1) {
		__darwin_fail();
		return (void *)-1;
	}
	return unsafe_assume_valid_pointer(p);
}

int shmdt(const void *shmaddr)
{
	return __k_shmdt(shmaddr) < 0 ? __darwin_fail() : 0;
}

int shmctl(int shmid, int cmd, struct shmid_ds *buf)
{
	unsigned char k[DW_SHMID_DS_SIZE];
	if (cmd != IPC_SET && cmd != IPC_STAT)
		return __k_shmctl(shmid, cmd, 0) < 0 ? __darwin_fail() : 0;
	if (!buf) { errno = EFAULT; return -1; }
	memset(k, 0, sizeof k);
	if (cmd == IPC_SET) {
		if (__k_shmctl(shmid, IPC_STAT, k) < 0) return __darwin_fail();
		perm_to_darwin(k, &buf->shm_perm);
		return __k_shmctl(shmid, IPC_SET, k) < 0 ? __darwin_fail() : 0;
	}
	if (__k_shmctl(shmid, IPC_STAT, k) < 0) return __darwin_fail();
	memset(buf, 0, sizeof *buf);
	perm_from_darwin(&buf->shm_perm, k);
	memcpy(&buf->shm_segsz, k + 24, sizeof buf->shm_segsz);
	buf->shm_lpid = (pid_t)get32(k, 32);
	buf->shm_cpid = (pid_t)get32(k, 36);
	buf->shm_nattch = (shmatt_t)get16(k, 40);
	buf->shm_atime = (time_t)get64(k, 44);
	buf->shm_dtime = (time_t)get64(k, 52);
	buf->shm_ctime = (time_t)get64(k, 60);
	return 0;
}

int msgget(key_t key, int msgflg)
{
	int r = __k_msgget((int)key, msgflg);
	return r < 0 ? __darwin_fail() : r;
}

int msgsnd(int msqid, const void *msgp, size_t msgsz, int msgflg)
{
	return __k_msgsnd(msqid, msgp, msgsz, msgflg) < 0 ? __darwin_fail() : 0;
}

ssize_t msgrcv(int msqid, void *msgp, size_t msgsz, long msgtyp, int msgflg)
{
	ssize_t n = __k_msgrcv(msqid, msgp, msgsz, msgtyp, msgflg);
	return n < 0 ? __darwin_fail() : n;
}

int msgctl(int msqid, int cmd, struct msqid_ds *buf)
{
	unsigned char k[DW_MSQID_DS_SIZE];
	unsigned long long qbytes;
	if (cmd != IPC_SET && cmd != IPC_STAT)
		return __k_msgctl(msqid, cmd, 0) < 0 ? __darwin_fail() : 0;
	if (!buf) { errno = EFAULT; return -1; }
	memset(k, 0, sizeof k);
	if (__k_msgctl(msqid, IPC_STAT, k) < 0) return __darwin_fail();
	if (cmd == IPC_SET) {
		perm_to_darwin(k, &buf->msg_perm);
		qbytes = (unsigned long long)buf->msg_qbytes;
		memcpy(k + 48, &qbytes, sizeof qbytes);
		return __k_msgctl(msqid, IPC_SET, k) < 0 ? __darwin_fail() : 0;
	}
	memset(buf, 0, sizeof *buf);
	perm_from_darwin(&buf->msg_perm, k);
	buf->msg_qnum = (msgqnum_t)get64(k, 40);
	buf->msg_qbytes = (msglen_t)get64(k, 48);
	buf->msg_lspid = (pid_t)get32(k, 56);
	buf->msg_lrpid = (pid_t)get32(k, 60);
	buf->msg_stime = (time_t)get64(k, 64);
	buf->msg_rtime = (time_t)get64(k, 76);
	buf->msg_ctime = (time_t)get64(k, 88);
	return 0;
}

int semget(key_t key, int nsems, int semflg)
{
	int r = __k_semget((int)key, nsems, semflg);
	return r < 0 ? __darwin_fail() : r;
}

int semop(int semid, struct sembuf *sops, size_t nsops)
{
	return __k_semop(semid, sops, nsops) < 0 ? __darwin_fail() : 0;
}

static int semctl_cmd(int cmd)
{
	switch (cmd) {
	case GETNCNT: return DW_GETNCNT;
	case GETPID: return DW_GETPID;
	case GETVAL: return DW_GETVAL;
	case GETALL: return DW_GETALL;
	case GETZCNT: return DW_GETZCNT;
	case SETVAL: return DW_SETVAL;
	case SETALL: return DW_SETALL;
	default: return cmd;
	}
}

/* Darwin's semctl() takes its fourth argument as a union semun, passed
 * by value through the variadic list: a pointer or an int, both of which
 * occupy one argument slot. */
int semctl(int semid, int semnum, int cmd, ...)
{
	unsigned char k[DW_SEMID_DS_SIZE];
	va_list ap;
	int r;
	switch (cmd) {
	case IPC_SET:
	case IPC_STAT: {
		struct semid_ds *buf;
		va_start(ap, cmd); buf = va_arg(ap, struct semid_ds *); va_end(ap);
		if (!buf) { errno = EFAULT; return -1; }
		memset(k, 0, sizeof k);
		if (__k_semctl(semid, semnum, IPC_STAT, (void *)k) < 0) return __darwin_fail();
		if (cmd == IPC_SET) {
			perm_to_darwin(k, &buf->sem_perm);
			return __k_semctl(semid, semnum, IPC_SET, (void *)k) < 0 ? __darwin_fail() : 0;
		}
		memset(buf, 0, sizeof *buf);
		perm_from_darwin(&buf->sem_perm, k);
		buf->sem_nsems = get16(k, 28);
		buf->sem_otime = (time_t)get64(k, 32);
		buf->sem_ctime = (time_t)get64(k, 44);
		return 0;
	}
	case GETALL:
	case SETALL: {
		unsigned short *array;
		va_start(ap, cmd); array = va_arg(ap, unsigned short *); va_end(ap);
		if (!array) { errno = EFAULT; return -1; }
		r = __k_semctl(semid, semnum, semctl_cmd(cmd), (void *)array);
		return r < 0 ? __darwin_fail() : r;
	}
	case SETVAL: {
		int val;
		va_start(ap, cmd); val = va_arg(ap, int); va_end(ap);
		r = __k_semctl(semid, semnum, DW_SETVAL, val);
		return r < 0 ? __darwin_fail() : 0;
	}
	default:
		r = __k_semctl(semid, semnum, semctl_cmd(cmd), 0);
		return r < 0 ? __darwin_fail() : r;
	}
}

// NOLINTEND(misc-include-cleaner)
