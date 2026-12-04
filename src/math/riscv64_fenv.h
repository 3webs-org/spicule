/* SPDX-FileCopyrightText: (C) 2026 Gavin John
 * SPDX-License-Identifier: GPL-3.0-or-later */

/* FFLAGS numbers exceptions from inexact (bit 0) to invalid (bit 4).
 * FRM uses nearest, toward zero, down and up in that order. */
static unsigned int riscv_flags(int excepts)
{
	unsigned int flags = 0;
	if (excepts & FE_INEXACT) flags |= 1u << 0;
	if (excepts & FE_UNDERFLOW) flags |= 1u << 1;
	if (excepts & FE_OVERFLOW) flags |= 1u << 2;
	if (excepts & FE_DIVBYZERO) flags |= 1u << 3;
	if (excepts & FE_INVALID) flags |= 1u << 4;
	return flags;
}

int feclearexcept(int excepts)
{
	__asm__ volatile("csrc fflags, %0" : : "r"(riscv_flags(excepts)));
	return 0;
}

int feraiseexcept(int excepts)
{
	__asm__ volatile("csrs fflags, %0" : : "r"(riscv_flags(excepts)));
	return 0;
}

int fetestexcept(int excepts)
{
	unsigned int flags;
	int result = 0;
	__asm__ volatile("frflags %0" : "=r"(flags));
	if (flags & (1u << 0)) result |= FE_INEXACT;
	if (flags & (1u << 1)) result |= FE_UNDERFLOW;
	if (flags & (1u << 2)) result |= FE_OVERFLOW;
	if (flags & (1u << 3)) result |= FE_DIVBYZERO;
	if (flags & (1u << 4)) result |= FE_INVALID;
	return result & excepts;
}

int fegetround(void)
{
	unsigned int mode;
	__asm__ volatile("frrm %0" : "=r"(mode));
	switch (mode) {
	case 0: return FE_TONEAREST;
	case 1: return FE_TOWARDZERO;
	case 2: return FE_DOWNWARD;
	case 3: return FE_UPWARD;
	default: return -1;
	}
}

int fesetround(int round)
{
	unsigned int mode;
	switch (round) {
	case FE_TONEAREST: mode = 0; break;
	case FE_TOWARDZERO: mode = 1; break;
	case FE_DOWNWARD: mode = 2; break;
	case FE_UPWARD: mode = 3; break;
	default: return -1;
	}
	__asm__ volatile("fsrm %0" : : "r"(mode));
	return 0;
}

int fegetenv(fenv_t *env)
{
	__asm__ volatile("frcsr %0" : "=r"(*env));
	return 0;
}

int fesetenv(const fenv_t *env)
{
	if (env == FE_DFL_ENV) {
		if (!dfl_env_ok) __fenv_init();
		env = &dfl_env;
	}
	__asm__ volatile("fscsr %0" : : "r"(*env));
	return 0;
}

int feholdexcept(fenv_t *env)
{
	/* The RISC-V floating-point ISA has no exception-trap enables. */
	fegetenv(env);
	return feclearexcept(FE_ALL_EXCEPT);
}
