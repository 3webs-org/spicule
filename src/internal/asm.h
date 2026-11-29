/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Object-format spelling for hand-written assembly shared by PE, ELF and
 * Mach-O builds. Mach-O prefixes every C-visible symbol with an
 * underscore (__USER_LABEL_PREFIX__ is "_" there) and has no .type or
 * .size directives; Apple's arm64 assembler also reads ';' as a comment,
 * so each macro below expands to exactly one statement.
 */
#ifndef _SPICULE_ASM_H
#define _SPICULE_ASM_H

#if defined(__APPLE__)
# define SYM(s) _##s
#else
# define SYM(s) s
#endif

#if defined(__APPLE__)
# define FUNC_TYPE(s)
# define FUNC_SIZE(s)
#else
# define FUNC_TYPE(s) .type SYM(s),%function
# define FUNC_SIZE(s) .size SYM(s), . - SYM(s)
#endif

#endif
