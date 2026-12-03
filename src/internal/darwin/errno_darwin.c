/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Darwin errno -> spicule errno. spicule's public numbering
 * (arch/generic/bits/errno.h) is Linux's; libsystem_kernel reports
 * BSD numbers through __error(). Every spicule errno name exists on
 * Darwin. Darwin-only codes map to the nearest POSIX meaning, noted per
 * row. Table generated from the two headers (<sys/errno.h> in the
 * macOS SDK and arch/generic/bits/errno.h) by name, not by hand.
 */

/* This translation unit implements spicule's freestanding -nostdinc
 * public-header contract; transitive ABI declarations are intentional,
 * so hosted include ownership and unused-include advice do not apply. */
// NOLINTBEGIN(misc-include-cleaner)
#include "darwin/kern.h"

static const unsigned char darwin_to_spicule[] = {
	[0] = 0,
	[1] = EPERM,
	[2] = ENOENT,
	[3] = ESRCH,
	[4] = EINTR,
	[5] = EIO,
	[6] = ENXIO,
	[7] = E2BIG,
	[8] = ENOEXEC,
	[9] = EBADF,
	[10] = ECHILD,
	[11] = EDEADLK,
	[12] = ENOMEM,
	[13] = EACCES,
	[14] = EFAULT,
	[15] = ENOTBLK,
	[16] = EBUSY,
	[17] = EEXIST,
	[18] = EXDEV,
	[19] = ENODEV,
	[20] = ENOTDIR,
	[21] = EISDIR,
	[22] = EINVAL,
	[23] = ENFILE,
	[24] = EMFILE,
	[25] = ENOTTY,
	[26] = ETXTBSY,
	[27] = EFBIG,
	[28] = ENOSPC,
	[29] = ESPIPE,
	[30] = EROFS,
	[31] = EMLINK,
	[32] = EPIPE,
	[33] = EDOM,
	[34] = ERANGE,
	[35] = EAGAIN,
	[36] = EINPROGRESS,
	[37] = EALREADY,
	[38] = ENOTSOCK,
	[39] = EDESTADDRREQ,
	[40] = EMSGSIZE,
	[41] = EPROTOTYPE,
	[42] = ENOPROTOOPT,
	[43] = EPROTONOSUPPORT,
	[44] = EPROTONOSUPPORT, /* ESOCKTNOSUPPORT */
	[45] = EOPNOTSUPP, /* ENOTSUP */
	[46] = EAFNOSUPPORT, /* EPFNOSUPPORT */
	[47] = EAFNOSUPPORT,
	[48] = EADDRINUSE,
	[49] = EADDRNOTAVAIL,
	[50] = ENETDOWN,
	[51] = ENETUNREACH,
	[52] = ENETRESET,
	[53] = ECONNABORTED,
	[54] = ECONNRESET,
	[55] = ENOBUFS,
	[56] = EISCONN,
	[57] = ENOTCONN,
	[58] = EPIPE, /* ESHUTDOWN */
	[59] = ENOBUFS, /* ETOOMANYREFS */
	[60] = ETIMEDOUT,
	[61] = ECONNREFUSED,
	[62] = ELOOP,
	[63] = ENAMETOOLONG,
	[64] = EHOSTUNREACH, /* EHOSTDOWN */
	[65] = EHOSTUNREACH,
	[66] = ENOTEMPTY,
	[67] = EAGAIN, /* EPROCLIM */
	[68] = EAGAIN, /* EUSERS */
	[69] = EDQUOT,
	[70] = ESTALE,
	[71] = EIO, /* EREMOTE */
	[72] = EIO, /* EBADRPC */
	[73] = EIO, /* ERPCMISMATCH */
	[74] = EIO, /* EPROGUNAVAIL */
	[75] = EIO, /* EPROGMISMATCH */
	[76] = EIO, /* EPROCUNAVAIL */
	[77] = ENOLCK,
	[78] = ENOSYS,
	[79] = EINVAL, /* EFTYPE */
	[80] = EACCES, /* EAUTH */
	[81] = EACCES, /* ENEEDAUTH */
	[82] = EIO, /* EPWROFF */
	[83] = EIO, /* EDEVERR */
	[84] = EOVERFLOW,
	[85] = ENOEXEC, /* EBADEXEC */
	[86] = ENOEXEC, /* EBADARCH */
	[87] = ENOEXEC, /* ESHLIBVERS */
	[88] = ENOEXEC, /* EBADMACHO */
	[89] = ECANCELED,
	[90] = EIDRM,
	[91] = ENOMSG,
	[92] = EILSEQ,
	[93] = ENODATA, /* ENOATTR */
	[94] = EBADMSG,
	[95] = EMULTIHOP,
	[96] = ENODATA,
	[97] = ENOLINK,
	[98] = ENOSR,
	[99] = ENOSTR,
	[100] = EPROTO,
	[101] = ETIME,
	[102] = EOPNOTSUPP,
	[103] = EPERM, /* ENOPOLICY */
	[104] = ENOTRECOVERABLE,
	[105] = EOWNERDEAD,
	[106] = ENOBUFS, /* EQFULL */
	[107] = EPERM, /* ENOTCAPABLE */
};

int __darwin_errno_from(int e)
{
	unsigned index = (unsigned)e;
	if (index >= sizeof darwin_to_spicule) return EIO;
	return darwin_to_spicule[index] ? darwin_to_spicule[index] : EIO;
}

int __darwin_errno(void)
{
	return __darwin_errno_from(*__k_error());
}

// NOLINTEND(misc-include-cleaner)
